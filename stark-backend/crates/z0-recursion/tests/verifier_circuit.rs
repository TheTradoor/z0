//! The whole native verifier of one app proof as one circuit, with no stated inputs: GKR, batch
//! constraints, the stacked reduction, the WHIR algebra and the WHIR hashing for every query, all
//! bound to one Fiat-Shamir transcript. What the circuit does not do yet is bind the preamble of
//! that transcript (vk hash, commitments, public values) to public inputs.
//!
//! The run is heavy (about 80 M main cells; the CPU reference prover needs about 6 GB at rate
//! 1/4 and more than 11 GB at rate 1/8), so the tests are ignored by default and use rate 1/4:
//!   cargo test --offline --release -p z0-recursion --test verifier_circuit -- --ignored --nocapture

use std::sync::Arc;

use openvm_stark_backend::{
    codec::Encode,
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{InteractionsFixture11, TestFixture},
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{
    p24_perm, pq_app_params, pq_root_params_johnson_m2_d52, pq_root_params_with_blowup, P24DuplexSpongeRecorder,
    Pq128InnerConfig, Pq128RootConfig, Pq128RootD52Config, PqConfig, PqRefEngine, PQ_JOHNSON_M2_D52,
};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    batch::{batch_claim_trace, batch_sumcheck_trace, batch_witness, BatchClaimAir, BatchLayout, BatchShape, BatchSumcheckAir, BatchWitness},
    batch_final::batch_final_program,
    ef10::{coeffs, from_coeffs, Ef10, D},
    gkr::{gkr_layer_trace, gkr_sumcheck_trace, GkrLayerAir, GkrSumcheckAir},
    merkle::{merkle_rows, merkle_trace, Digest, MerklePathAir},
    program::{program_trace, Program, ProgramAir},
    stack::{stack_claim_trace, stack_uni_trace, stack_witness, uni_trace, StackClaimAir, StackLayout, StackUniAir, StackWitness},
    stack_final::{claim_positions, stack_final_program},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{
        batch_trace, fold_trace, initial_batch_trace, initial_claim_trace, query_trace, sumcheck_trace, whir_witness, SumcheckRound,
        WhirBatchAir, WhirFoldAir, WhirInitialBatchAir, WhirInitialClaimAir, WhirLayout, WhirQueryAir, WhirSumcheckAir, WhirWitness,
    },
    whir_final::{
        final_coeff_trace, final_horner_trace, final_mle_trace, final_point_trace, final_witness, FinalCoeffAir, FinalHornerAir,
        FinalLayout, FinalMleAir, FinalPointAir, FinalWitness,
    },
    whir_hash::{
        bind_trace, commit_trace, leaf_hash_trace, leaf_rows, node_trace, top_trace, BindAir, CommitAir, CosetOpening, HashPlan, TopAir, LeafHashAir, NodeAir,
        ROWS_PER_NODE,
    },
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const CLAIM_BUS: u16 = 4;
const QUERY_BUS: u16 = 7;
const VALUE_BUS: u16 = 8;
const FOLD_BUS: u16 = 9;
const INDEX_BUS: u16 = 10;
const FINAL_BUS: u16 = 11;
const CELL_BUS: u16 = 12;
const TABLE_BUS: u16 = 13;
const EVAL_BUS: u16 = 14;
const TERM_BUS: u16 = 15;
const TREE_BUS: u16 = 16;
const DIGEST_BUS: u16 = 17;
const ROOT_BUS: u16 = 18;
const COMMIT_BUS: u16 = 19;
const STACK_BUS: u16 = 21;
const STACK_CLAIM_BUS: u16 = 22;
const GKR_CLAIM_BUS: u16 = 23;
const GKR_OUT_BUS: u16 = 24;
const GKR_RESULT_BUS: u16 = 25;
const BATCH_SUM_BUS: u16 = 26;
const BATCH_CLAIM_BUS: u16 = 27;
const BATCH_NODE_BUS: u16 = 28;
const STACK_NODE_BUS: u16 = 29;

fn log2_rows(n: usize) -> usize {
    n.max(1).next_power_of_two().trailing_zeros() as usize
}

/// The verifier circuit of one app proof and its witness.
struct VerifierCircuit<RC> {
    params: SystemParams,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
    proof: Proof<SC>,
    shape: BatchShape,
    bl: BatchLayout,
    sl: StackLayout,
    bw: BatchWitness,
    sw: StackWitness,
    batch_program: Program,
    stack_program: Program,
    layout: WhirLayout,
    whir_start: usize,
    whir: WhirWitness,
    fl: FinalLayout,
    fw: FinalWitness,
    plan: HashPlan,
    t_commit: Vec<usize>,
    commits: Vec<Digest>,
    _outer: std::marker::PhantomData<RC>,
}

impl<RC: PqConfig> VerifierCircuit<RC> {
    /// `tamper`: change one opened cell of the proof after the native verification. Every
    /// component then sees the same changed proof; only the Merkle root differs.
    fn new(tamper: bool) -> Self {
        let params = pq_app_params(16).unwrap();
        let engine = PqRefEngine::<SC>::new(params.clone());
        let (vk, mut proof): (MultiStarkVerifyingKey<SC>, Proof<SC>) = InteractionsFixture11.keygen_and_prove(&engine);
        let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
        verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
        let log = recorder.into_log();
        let (is_sample, values) = (log.samples().to_vec(), log.values().to_vec());

        // Batch constraints and the stacked reduction.
        let heights: Vec<Option<usize>> = proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
        let shape = BatchShape::new(&vk.inner, &heights);
        let bl = BatchLayout::new(&shape);
        let layout = WhirLayout::new(&params);
        let whir_start = values.len() - layout.len();
        let widths: Vec<usize> = proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect();
        let sl = StackLayout::new(&params, whir_start, widths.iter().sum());
        assert_eq!(&is_sample[bl.t_alpha..bl.end], &bl.is_sample()[..]);
        assert_eq!(bl.end, sl.t_lambda);
        let bw = batch_witness(&shape, &bl, &values).expect("batch replay");
        let batch_program = batch_final_program(&vk.inner, &shape, &bl);
        let ext = |t: usize| -> Ef10 { from_coeffs(&core::array::from_fn(|k| values[t + k])) };
        let claims: Vec<(Ef10, Ef10)> = claim_positions(&shape, &bl).into_iter().map(|t| (ext(t), ext(t + D))).collect();
        let sw = stack_witness(&sl, &claims, &values).expect("stack replay");
        let stack_program = stack_final_program(&shape, &bl, &sl);

        // The commitments, in the transcript: common main and the folded codewords.
        let honest = Self::cosets(&proof, &layout, &whir_witness::<SC>(&params, &layout, &proof.whir_proof, &proof.stacking_proof.stacking_openings, &values[whir_start..]));
        let roots = HashPlan::new(&honest).roots;
        let trees = widths.len() + layout.rounds.len() - 1;
        let mut commits = vec![[BabyBear::ZERO; 16]; trees];
        for (c, root) in honest.iter().zip(&roots) {
            commits[c.commit] = *root;
        }
        assert_eq!(commits[0], proof.common_main_commit);
        let t_commit: Vec<usize> = commits
            .iter()
            .map(|root| (0..values.len() - 16).find(|&t| values[t..t + 16] == root[..] && is_sample[t..t + 16].iter().all(|&s| !s)).expect("commitment in the transcript"))
            .collect();

        if tamper {
            proof.whir_proof.initial_round_opened_rows[0][5][3][0] += BabyBear::ONE;
        }
        let whir = whir_witness::<SC>(&params, &layout, &proof.whir_proof, &proof.stacking_proof.stacking_openings, &values[whir_start..]);
        let fl = FinalLayout::new(&params, &layout, whir_start, widths.iter().sum());
        let fw = final_witness(&fl, &whir, &proof.whir_proof.final_poly, &values);
        let plan = HashPlan::new(&Self::cosets(&proof, &layout, &whir));
        Self {
            params,
            is_sample,
            values,
            proof,
            shape,
            bl,
            sl,
            bw,
            sw,
            batch_program,
            stack_program,
            layout,
            whir_start,
            whir,
            fl,
            fw,
            plan,
            t_commit,
            commits,
            _outer: std::marker::PhantomData,
        }
    }

    /// Every opened coset of the proof: all queries of all rounds, all trees.
    fn cosets(proof: &Proof<SC>, layout: &WhirLayout, whir: &WhirWitness) -> Vec<CosetOpening> {
        let wp = &proof.whir_proof;
        let initial = wp.initial_round_opened_rows.len();
        let mut cosets = Vec::new();
        for (r, round) in whir.rounds.iter().enumerate() {
            for q in 0..layout.rounds[r].num_queries {
                let index = round.queries[q].index as u32;
                if r == 0 {
                    for tree in 0..initial {
                        cosets.push(CosetOpening {
                            round: 0,
                            query: q,
                            tree,
                            commit: tree,
                            leaves: wp.initial_round_opened_rows[tree][q].clone(),
                            salt: Vec::new(),
                            index,
                            siblings: wp.initial_round_merkle_proofs[tree][q].clone(),
                        });
                    }
                } else {
                    cosets.push(CosetOpening {
                        round: r,
                        query: q,
                        tree: 0,
                        commit: initial + r - 1,
                        leaves: wp.codeword_opened_values[r - 1][q].iter().map(|v| coeffs(*v).to_vec()).collect(),
                        salt: Vec::new(),
                        index,
                        siblings: wp.codeword_merkle_proofs[r - 1][q].clone(),
                    });
                }
            }
        }
        cosets
    }

    fn widths(&self) -> Vec<usize> {
        self.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect()
    }

    fn openings(&self) -> Vec<Ef10> {
        self.proof.stacking_proof.stacking_openings.iter().flatten().copied().collect()
    }

    fn log_domain(&self) -> usize {
        self.params.l_skip + self.params.n_stack + self.params.log_blowup
    }

    /// Merkle trees per query: every commitment in round 0, the folded codeword later.
    fn trees(&self) -> Vec<usize> {
        (0..self.layout.rounds.len()).map(|r| if r == 0 { self.widths().len() } else { 1 }).collect()
    }

    fn depths(&self) -> Vec<usize> {
        self.plan.paths.iter().map(|p| p.siblings.len()).collect()
    }


    /// How often every transcript position is looked up by the circuit.
    fn lookups(&self) -> Vec<u32> {
        let (fl, at) = (&self.fl, self.whir_start);
        let mut k = vec![0u32; self.values.len()];
        // GKR, batch constraints, the stacked reduction.
        self.bl.add_lookups(&mut k);
        self.batch_program.add_lookups(&mut k);
        for t in self.sl.t_lambda..self.sl.t_openings {
            k[t] += 1;
        }
        for t in claim_positions(&self.shape, &self.bl) {
            k[t..t + 2 * D].iter_mut().for_each(|x| *x += 1);
        }
        self.stack_program.add_lookups(&mut k);
        // The commitments.
        for &t in &self.t_commit {
            k[t..t + 16].iter_mut().for_each(|x| *x += 1);
        }
        // The WHIR algebra.
        let mut add = |from: usize, len: usize, n: u32| {
            for i in 0..len {
                k[from + i] += n;
            }
        };
        let total = self.openings().len();
        add(at + self.layout.mu, D, 2);
        add(at - total * D, total * D, 1);
        for round in &self.layout.rounds {
            for &(ev1, ev2, alpha) in &round.sumcheck {
                add(at + ev1, D, 1);
                add(at + ev2, D, 1);
                add(at + alpha, D, 1 + round.num_queries as u32);
            }
            add(at + round.queries, round.num_queries, 1);
            add(at + round.gamma, D, 1);
            if let Some((_, _, y0)) = round.commit_z0_y0 {
                add(at + y0, D, 1);
            }
        }
        add(fl.t_final_poly, D << fl.f, 1);
        for (m, &t) in fl.t_alpha.iter().enumerate() {
            add(t, D, if m >= fl.k { 2 } else { 1 });
        }
        for i in 0..fl.rounds - 1 {
            add(fl.t_z0[i], D, 1);
            add(fl.t_gamma[i], D, 1);
        }
        add(fl.t_u[0], D, 1);
        for i in fl.l_skip..fl.t {
            add(fl.t_u[i + 1 - fl.l_skip], D, 1);
        }
        for d in 0..fl.f {
            add(fl.t_u[fl.t + fl.f - d - fl.l_skip], D, 1 << d);
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        log2_rows(transcript_rows(&self.is_sample).len())
    }

    fn traces(&self) -> Vec<(&'static str, RowMajorMatrix<BabyBear>)> {
        let p = &self.plan;
        let samples: Vec<Vec<BabyBear>> =
            self.layout.rounds.iter().map(|r| (0..r.num_queries).map(|q| self.values[self.whir_start + r.queries + q]).collect()).collect();
        let whir_rounds: Vec<SumcheckRound> = self.whir.rounds.iter().flat_map(|r| r.sumcheck.iter().copied()).collect();
        let stack_rounds: Vec<SumcheckRound> =
            self.sw.rounds.iter().zip(&self.sw.u[1..]).map(|(&(claim, ev1, ev2), &alpha)| SumcheckRound { claim, ev1, ev2, alpha }).collect();
        let gkr = self.bw.gkr.as_ref().expect("the proof has interactions");
        vec![
            ("transcript", transcript_trace(&self.is_sample, &self.values, self.transcript_log_rows()).0),
            ("gkr sumcheck", gkr_sumcheck_trace(gkr)),
            ("gkr layers", gkr_layer_trace(gkr)),
            ("batch terms", batch_claim_trace(&self.bw)),
            ("batch univariate", uni_trace(&self.bw.uni_coeffs, self.bw.r[0], self.shape.l_skip).0),
            ("batch sumcheck", batch_sumcheck_trace(&self.bl, &self.bw)),
            ("batch final program", program_trace(&self.batch_program, &self.values).0),
            ("stack claims", stack_claim_trace(&self.sw).0),
            ("stack univariate", stack_uni_trace(&self.sl, &self.sw).0),
            ("stack sumcheck", sumcheck_trace(&stack_rounds).0),
            ("stack final program", program_trace(&self.stack_program, &self.values).0),
            ("whir initial claim", initial_claim_trace(self.whir.mu, &self.openings()).0),
            ("whir initial batch", initial_batch_trace(&self.layout, self.whir.mu, &self.proof.whir_proof.initial_round_opened_rows).0),
            ("whir sumcheck", sumcheck_trace(&whir_rounds).0),
            ("whir query", query_trace(&self.layout, self.log_domain(), &samples).0),
            ("whir fold", fold_trace(&self.layout, &self.whir).0),
            ("whir batch", batch_trace(&self.layout, &self.whir).0),
            ("final coefficients", final_coeff_trace(&self.fw.final_poly)),
            ("final horner", final_horner_trace(&self.fl, &self.fw).0),
            ("final points", final_point_trace(&self.fl, &self.fw).0),
            ("final mle", final_mle_trace(&self.fl, &self.fw).0),
            ("leaf hashes", leaf_hash_trace(&p.leaf_inputs, log2_rows(leaf_rows(&p.leaf_shapes))).0),
            ("coset nodes", node_trace(&p.node_inputs, log2_rows(p.nodes.len() * ROWS_PER_NODE)).0),
            ("merkle paths", merkle_trace(&p.paths, log2_rows(merkle_rows(&self.depths()))).0),
            ("commitments", commit_trace(&self.commits)),
            ("path binding", bind_trace(&p.bound)),
            ("tree tops", top_trace(&p.top_nodes, log2_rows(p.top_shape.len() * ROWS_PER_NODE))),
        ]
    }
}

impl<RC: PqConfig> TestFixture<RC> for VerifierCircuit<RC> {
    fn airs(&self) -> Vec<AirRef<RC>> {
        let (bl, sl, layout, at, fl, p) = (&self.bl, &self.sl, &self.layout, self.whir_start, &self.fl, &self.plan);
        let gkr = bl.gkr.as_ref().expect("the proof has interactions");
        let widths = self.widths();
        vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &self.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(GkrSumcheckAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, gkr)),
            Arc::new(GkrLayerAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, GKR_RESULT_BUS, gkr)),
            Arc::new(BatchClaimAir::new(TRANSCRIPT_BUS, GKR_RESULT_BUS, BATCH_SUM_BUS, bl)),
            Arc::new(StackUniAir::with_positions(TRANSCRIPT_BUS, BATCH_SUM_BUS, BATCH_CLAIM_BUS, bl.t_coeffs, bl.n_uni, bl.t_r0, self.shape.l_skip)),
            Arc::new(BatchSumcheckAir::new(TRANSCRIPT_BUS, BATCH_CLAIM_BUS, bl)),
            Arc::new(ProgramAir::new(TRANSCRIPT_BUS, BATCH_NODE_BUS, BATCH_CLAIM_BUS, &self.batch_program)),
            Arc::new(StackClaimAir::from_transcript(TRANSCRIPT_BUS, STACK_BUS, sl, &claim_positions(&self.shape, bl))),
            Arc::new(StackUniAir::new(TRANSCRIPT_BUS, STACK_BUS, STACK_CLAIM_BUS, sl)),
            Arc::new(WhirSumcheckAir::from_groups(TRANSCRIPT_BUS, STACK_CLAIM_BUS, &[sl.rounds.clone()])),
            Arc::new(ProgramAir::new(TRANSCRIPT_BUS, STACK_NODE_BUS, STACK_CLAIM_BUS, &self.stack_program)),
            Arc::new(WhirInitialClaimAir::new(TRANSCRIPT_BUS, CLAIM_BUS, layout, at, widths.iter().sum())),
            Arc::new(WhirInitialBatchAir::new(TRANSCRIPT_BUS, CELL_BUS, VALUE_BUS, layout, at, &widths)),
            Arc::new(WhirSumcheckAir::new(TRANSCRIPT_BUS, CLAIM_BUS, layout, at)),
            Arc::new(WhirQueryAir::new(TRANSCRIPT_BUS, QUERY_BUS, INDEX_BUS, layout, at, self.log_domain(), &self.trees())),
            Arc::new(WhirFoldAir::new(TRANSCRIPT_BUS, QUERY_BUS, VALUE_BUS, FOLD_BUS, layout, at)),
            Arc::new(WhirBatchAir::new(TRANSCRIPT_BUS, CLAIM_BUS, FOLD_BUS, FINAL_BUS, layout, at)),
            Arc::new(FinalCoeffAir::new(TRANSCRIPT_BUS, TABLE_BUS, fl, fl.num_points() + 1)),
            Arc::new(FinalHornerAir::new(TABLE_BUS, EVAL_BUS, fl)),
            Arc::new(FinalPointAir::new(TRANSCRIPT_BUS, FINAL_BUS, EVAL_BUS, TERM_BUS, CLAIM_BUS, fl)),
            Arc::new(FinalMleAir::new(TRANSCRIPT_BUS, TABLE_BUS, TREE_BUS, TERM_BUS, fl)),
            Arc::new(LeafHashAir::new(CELL_BUS, VALUE_BUS, DIGEST_BUS, &p.leaf_shapes, log2_rows(leaf_rows(&p.leaf_shapes)))),
            Arc::new(NodeAir::new(DIGEST_BUS, &p.nodes, log2_rows(p.nodes.len() * ROWS_PER_NODE))),
            Arc::new(MerklePathAir::with_leaf_ids(DIGEST_BUS, ROOT_BUS, &self.depths(), &p.path_leaf_ids, log2_rows(merkle_rows(&self.depths())))),
            Arc::new(CommitAir::new(TRANSCRIPT_BUS, COMMIT_BUS, &self.t_commit, &p.commit_lookups, &p.depths)),
            Arc::new(BindAir::new(ROOT_BUS, INDEX_BUS, COMMIT_BUS, &p.bindings)),
            Arc::new(TopAir::new(COMMIT_BUS, &p.top_shape, log2_rows(p.top_shape.len() * ROWS_PER_NODE))),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>> {
        let per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<RC>>)> = self
            .traces()
            .iter()
            .enumerate()
            .map(|(i, (_, t))| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        ProvingContext::new(per_air)
    }
}

fn run<RC: PqConfig>(name: &str, mut params: SystemParams) {
    // Measurement only: the presets bound the stacked width below this circuit's, and the
    // soundness estimator was not rerun for the wider stack.
    params.w_stack = params.w_stack.max(1024);
    let params = z0_recursion::circuit_params(params);
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    let engine = PqRefEngine::<RC>::new(params);
    let fx = VerifierCircuit::<RC>::new(false);
    let (pk, vk) = fx.keygen(&engine);
    let t = std::time::Instant::now();
    let proof = fx.prove(&engine, &pk);
    let prove_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    engine.verify(&vk, &proof).expect("the verifier circuit verifies");
    let verify_s = t.elapsed().as_secs_f64();
    let stacked: usize = proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
    eprintln!(
        "{name}: queries {queries:?}, {stacked} stacked columns, {} bytes, prove {prove_s:.2} s, verify {verify_s:.3} s",
        proof.encode_to_vec().unwrap().len()
    );
    // Where the bytes are, from element counts (4 bytes per base element, 40 per extension
    // element, the digest size of the configuration).
    let wp = &proof.whir_proof;
    let digest = core::mem::size_of_val(&proof.common_main_commit);
    let mut accounted = 0usize;
    let mut line = |what: &str, bytes: usize| {
        accounted += bytes;
        eprintln!("  {what}: {bytes} bytes");
    };
    let (mut rows_main, mut paths_main, mut rows_other, mut paths_other) = (0, 0, 0, 0);
    for (c, (rows, paths)) in wp.initial_round_opened_rows.iter().zip(&wp.initial_round_merkle_proofs).enumerate() {
        let r: usize = rows.iter().flatten().map(|row| 4 * row.len()).sum();
        let p: usize = paths.iter().map(|path| digest * path.len()).sum();
        if c == 0 {
            (rows_main, paths_main) = (r, p);
        } else {
            rows_other += r;
            paths_other += p;
        }
    }
    line("initial round, common main: opened rows", rows_main);
    line("initial round, common main: Merkle paths", paths_main);
    line(&format!("initial round, {} other commitments: opened rows", wp.initial_round_opened_rows.len() - 1), rows_other);
    line(&format!("initial round, {} other commitments: Merkle paths", wp.initial_round_opened_rows.len() - 1), paths_other);
    line("later rounds: opened values", wp.codeword_opened_values.iter().flatten().map(|v| 40 * v.len()).sum());
    line("later rounds: Merkle paths", wp.codeword_merkle_proofs.iter().flatten().map(|path| digest * path.len()).sum());
    line("final polynomial, WHIR sumchecks, out-of-domain values", 40 * (wp.final_poly.len() + 2 * wp.whir_sumcheck_polys.len() + wp.ood_values.len()));
    line("column openings", proof.batch_constraint_proof.column_openings.iter().flatten().map(|v| 40 * v.len()).sum());
    line("stacking openings", 40 * stacked);
    eprintln!("  accounted: {accounted} bytes");
}

/// The complete circuit under the tree-node profile, with its cell counts.
#[test]
#[ignore]
fn verifier_circuit_proves_and_verifies() {
    let fx = VerifierCircuit::<SC>::new(false);
    assert_eq!(fx.fw.acc, fx.whir.rounds.last().unwrap().claim_out);
    let mut total = 0;
    for (name, t) in fx.traces() {
        total += t.values.len();
        println!("{name}: {} rows x {} columns = {} cells", t.height(), t.width(), t.values.len());
    }
    println!(
        "verifier circuit of the toy app proof: {total} main cells in {} AIRs; transcript {} elements; {} leaf, {} node and {} path permutations",
        fx.traces().len(),
        fx.values.len(),
        leaf_rows(&fx.plan.leaf_shapes),
        fx.plan.nodes.len() * ROWS_PER_NODE,
        merkle_rows(&fx.depths())
    );
    drop(fx);
    run::<SC>("tree node: unique, poseidon2-24, rate 1/4, H 2^20", pq_app_params(20).unwrap());
}

/// A proof whose opened cell was changed is refused: algebra and hashing see the same changed
/// cell, and the Merkle root is no longer the commitment in the transcript.
#[test]
#[ignore]
fn a_changed_opened_cell_is_refused() {
    let mut params = pq_app_params(20).unwrap();
    params.w_stack = params.w_stack.max(1024);
    let params = z0_recursion::circuit_params(params);
    let engine = PqRefEngine::<SC>::new(params);
    let fx = VerifierCircuit::<SC>::new(true);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)));
}

/// Bytes and times under the root profile (SHA3-512, unique decoding) at rate 1/4.
#[test]
#[ignore]
fn verifier_circuit_root_measure() {
    run::<Pq128RootConfig>("root: unique, sha3-512, rate 1/4", pq_root_params_with_blowup(2).unwrap());
}

/// The experimental Johnson m = 2 / 52-byte profile at rate 1/4, if the preset reaches the target
/// there.
#[test]
#[ignore]
fn verifier_circuit_root_johnson_measure() {
    match pq_root_params_johnson_m2_d52(2) {
        Ok(params) => run::<Pq128RootD52Config>(&format!("root: {PQ_JOHNSON_M2_D52}, rate 1/4"), params),
        Err(_) => eprintln!("root: {PQ_JOHNSON_M2_D52}: no rate 1/4 preset at the target"),
    }
}
