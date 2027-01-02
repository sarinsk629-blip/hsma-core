# HSMA PoUW — GEMM Sum-Check Proof Specification (P21, DEF-447)

Status: **specification of the implemented construction** (P20 production commit `855bdd5`). Written so a
reviewer can audit the proof system without reading the C++. Every byte layout below was traced from
`include/hsma/{pouw,sumcheck,pcs,poseidon,proofserde}.hpp` and cross-checked against the independent Python
reference verifier (`examples/pouw_experiment/reference_verifier.py`, DEF-448), which agrees with the C++ on
every golden vector and on 1,278 mutated proofs.

**This document is not a security proof.** Section 7 states the soundness bound under explicit assumptions and
names what has NOT been independently reviewed.

---

## 1. The statement being proved

Let $\mathbb{F}_p$ be the Pallas base field, $p = $ `0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001`
(a 255-bit prime; the exact integer is in `generated/pallas_params_gen.hpp`).

The prover holds three matrices $A \in \mathbb{F}_p^{r \times k}$, $B \in \mathbb{F}_p^{k \times c}$,
$C \in \mathbb{F}_p^{r \times c}$ and claims:

$$C = A \cdot B \qquad \text{(matrix product over } \mathbb{F}_p\text{)}$$

The verifier holds $A$, $B$ and the **delivered** $C$ (the "external-proof" transport, `proofserde`), or in
recompute mode holds its own $A, B$ and the delivered $C$. The verifier never performs the $rkc$ multiply.

Dimensions: $r, c, k$ are unsigned 32-bit; the node admits $64 < n \le 256$ for square $n \times n$ claims
by default (`usefulwork::CLAIM_N_MAX`), or $64 < n \le \texttt{--claim-n-max}$ (at most 16,384) when the operator
raises the band (DEF-464); the proof system itself accepts any $r, c, k \ge 1$ with
$r k, k c, r c \le 2^{28}$ and $\lceil\log_2 k\rceil \le 27$. The verifier's cost is
$\Theta(n^2)$ — three array commitments (a hash of every canonical element) and three folds — and is
modelled in `docs/ECONOMIC_FEASIBILITY.md` (DEF-463). The claim $\sum_{i,j}\gamma^i\delta^j C_{ij}$ is
computed row by row (one multiply per element); the value is the same integer either way (DEF-463).

**What is NOT proved:** that $A$ is a registered model's weights, that $B$ is a real input, or that the result
is useful. Those are binding checks (Pedersen vector commitments against a registration, `verify_gemm_v3`) and
demand-policy checks, outside this specification.

---

## 2. The reduction (one degree-2 sum-check binds the whole GEMM)

Choose $\gamma, \delta \in \mathbb{F}_p$ (derived in §4). Define the folded vectors $a, b \in \mathbb{F}_p^{k}$:

$$a_j = \sum_{i=0}^{r-1} \gamma^i A_{ij} \qquad b_j = \sum_{l=0}^{c-1} \delta^l B_{jl}$$

and the claim value from the output:

$$\textsf{claim} = \sum_{i=0}^{r-1}\sum_{l=0}^{c-1} \gamma^i \delta^l\, C_{il}$$

**Identity.** If $C = AB$ then $\sum_{j=0}^{k-1} a_j b_j = \textsf{claim}$, because
$\sum_j a_j b_j = \sum_{i,l} \gamma^i\delta^l \sum_j A_{ij}B_{jl} = \sum_{i,l}\gamma^i\delta^l C_{il}$.

**Deviation lemma.** If $C' \ne AB$ then with $D = C' - AB \ne 0$,
$\textsf{claim}(C') - \sum_j a_jb_j = \sum_{i<l}\gamma^i\delta^l D_{il} = D(\gamma, \delta)$, a nonzero polynomial in
the two variables $(\gamma, \delta)$ with ordinary degree $\le r-1$ in $\gamma$ and $\le c-1$ in $\delta$, so
**total degree $\le r + c - 2$**. By Schwartz–Zippel over $\mathbb{F}_p^2$ it vanishes at a uniform
$(\gamma,\delta)$ with probability $\le (r+c-2)/p$ — at $256 \times 256$, $510/p \approx 2^{-245}$.

> **Correction (P22, DEF-458).** The first version of this document (P21) stated the bound as
> $\big(\lceil\log_2 r\rceil + \lceil\log_2 c\rceil\big)/p = 16/p$ at $n = 256$, calling $D$
> "multilinear". That was wrong: $\gamma$ is raised to the integer power $i$, not sampled per bit, so the
> multilinear (per-bit-variable) degree does not apply. The external review found the error; the corrected
> bound is $510/p$, still far below the 128-bit claim, which is dominated by the commitment assumption.

The sum-check is over the **padded** cube: $a, b$ are zero-padded to length $2^{\nu}$, $\nu = \lceil\log_2 k\rceil$.

---

## 3. The degree-2 sum-check

Variables $x_0, \dots, x_{\nu-1}$ index the $2^\nu$ positions (LSB-first: variable $v$ is bit $v$ of the index).

**Round $i$** ($i = 0, \dots, \nu-1$): the prover sends $g_i(0), g_i(1), g_i(2)$ where $g_i$ is the degree-2
univariate restriction

$$g_i(X) = \sum_{\mathbf{x}' \in \{0,1\}^{\nu-i-1}} \tilde a(r_0,\dots,r_{i-1},X,\mathbf{x}')\,\tilde b(r_0,\dots,r_{i-1},X,\mathbf{x}')$$

computed as $p_0 = \sum_j a_{2j}b_{2j}$, $p_1 = \sum_j a_{2j+1}b_{2j+1}$,
$p_2 = \sum_j (2a_{2j+1}-a_{2j})(2b_{2j+1}-b_{2j}) = g_i(2)$ (CA-R80).

**Verifier checks per round:** (i) $g_i(0) + g_i(1) = c_i$ (the running claim); (ii) the challenge $r_i$
equals the FS derivation of §4.2; (iii) $c_{i+1} = \lambda(r_i)$ where $\lambda$ is the Lagrange interpolation
through $(0, p_0), (1, p_1), (2, p_2)$:

$$\lambda(X) = p_0\,\frac{(X-1)(X-2)}{2} + p_1\,X(2-X) + p_2\,\frac{X(X-1)}{2}$$

**Final check:** $\tilde a(r_0,\dots,r_{\nu-1}) \cdot \tilde b(r_0,\dots,r_{\nu-1}) = c_\nu$ (DEFECT-163 closure).

**Degree bound.** Each $g_i$ is a product of two multilinear restrictions, hence degree $\le 2$ in $X$. A
cheating prover who sends $g_i' \ne g_i$ is accepted iff $r_i$ is a root of the nonzero degree-$\le 2$
polynomial $g_i' - \lambda_i$ — at most 2 points.

---

## 4. The Fiat–Shamir transform

### 4.1 The commitments (fixed before the challenges exist)

$$\textsf{comA} = \textsf{Commit}(A),\quad \textsf{comB} = \textsf{Commit}(B),\quad \textsf{comC} = \textsf{Commit}(C)$$

**Law `sponge` (the default, bit-identical to every earlier receipt).** `Commit` is the Poseidon-3 sponge:
state $(s_0, s_1, s_2)$ initialised to $(0, 0, \textsf{IV}[\texttt{HSM\_SUMCHECK\_v1}])$; elements are
absorbed two at a time into $s_0, s_1$ by field addition, a permutation after each pair; after the array,
absorb the element count and the value $1$; if the position is odd permute once more; output $s_0$.

**Law `sha2` (opt-in, DEF-446).** With $m$ = number of elements and $\textsf{le}(x)$ the 32-byte canonical
little-endian encoding:

$$\textsf{Commit}(X) = \textsf{h2f}\!\left(\textsf{SHA256}\big(\texttt{"HSM\_POUW\_COMMIT\_v2|"} \,\|\, \textsf{le32}(m) \,\|\, \textsf{le}(x_1) \,\|\cdots\|\, \textsf{le}(x_m)\,\|\, \textsf{le64}(\textsf{nonce})\big)\right)$$

where `h2f` is rejection sampling: the digest is read as a little-endian integer; if it is $\ge p$ the nonce is
incremented and the hash repeated; otherwise it is the field element. Expected 4 hashes
($p/2^{256} = 0.25$ exactly, because $p \approx 2^{254}$). The nonce is appended **inside** the hashed message,
so no two different arrays can collide through the sampling.

### 4.2 The challenges

With $\textsf{Poseidon3}_d(x, y) = \textsf{permute}(x, y, \textsf{IV}[d]).s_0$ (a two-input Poseidon in domain $d$):

$$s = \textsf{Poseidon3}_{P}\!\big(\textsf{Poseidon3}_{P}(r, c),\, k\big)$$
$$\textsf{root} = \textsf{Poseidon3}_{P}\!\big(\textsf{Poseidon3}_{P}(\textsf{comA}, \textsf{comB}),\ \textsf{Poseidon3}_{P}(\textsf{comC}, s)\big)$$
$$\gamma = \textsf{Poseidon3}_{P}(\textsf{root},\, 2\nu + 1), \qquad \delta = \textsf{Poseidon3}_{P}(\textsf{root},\, 2\nu + 2)$$

where $P = \texttt{HSM\_POUW\_v1}$, $r, c, k$ are encoded as field elements and $\nu \ge 0$ is the
least integer for which both challenges are non-zero (almost always 0; a zero challenge would fold
the output to one row or column). The shape rides the challenges (DEF-411b): a proof cannot be
re-labelled with different dimensions.

> **Correction (P25, DEF-478).** Until 2027-01-02 $\gamma$ was a function of $\textsf{comA},
> \textsf{comB}$ and the shape only, and $\delta$ chained through $\gamma$. The prover knows
> $\textsf{comA}$ and $\textsf{comB}$ before it chooses the output, so it could choose a wrong $C'$
> whose fold $\sum_{i,l}\gamma^i\delta^l C'_{il}$ equals the true product's fold (two cancelling
> cells, or the folded product in row 0 and zeros elsewhere); the deviation lemma below does not
> apply to a prover who sees the challenges first. Both challenges now depend on $\textsf{comC}$,
> a collision-resistant hash of the output, so the output is fixed before any challenge exists.
> Proofs produced before this change do not verify.
**Sum-check round challenge.** With $S = \texttt{HSM\_SUMCHECK\_v1}$:

$$r_i = \textsf{Poseidon3}_{S}\!\big(\textsf{Poseidon3}_{S}\big(\textsf{Poseidon3}_{S}(p_0, p_1),\, p_2\big),\, c_i\big)$$

### 4.3 The transcript, as a reviewer must see it

The sum-check round challenge $r_i$ is derived from **round $i$'s message and claim only**. It does not fold in
a running transcript state, so round $i$'s challenge does not bind rounds $0..i-1$.

**Why this is still sound (the argument a reviewer must check).** The sum-check soundness proof needs
$r_i$ to be uniform *conditional on the prover's view before round $i$*, which includes all earlier rounds.
Because $r_i = H(p_0, p_1, p_2, c_i)$ and $c_i$ is a deterministic function of every earlier round (through
the Lagrange recurrence), the challenge is a function of the entire prefix. A prover who alters round $j < i$
changes $c_i$ and therefore $r_i$. There is no "grind one round independently" attack; the binding is
transitive through the claims.

**What a reviewer should still probe.** This argument assumes Poseidon behaves as a random oracle on this
domain. A structured weakness in Poseidon that let an adversary find $(p_0,p_1,p_2,c_i)$ with a chosen $r_i$
would break the round. We claim nothing about Poseidon beyond the standard assumption; Poseidon-3 with
$R_F = 8, R_P = 56$ over a 255-bit field is the construction used; its security is an **external assumption**.

---

## 5. The verifier, in full

`verify_gemm_v2(P, A, B, C)` — in this order, fail-closed at the first failure:

| Step | Check | Kills |
|---|---|---|
| 0 | $\|A\| = rk$, $\|B\| = kc$, $\|C\| = rc$; $r,c,k \ge 1$ | zero-work transcripts, label inflation |
| 0b | $T.nv = O.nv = \lceil \log_2 k\rceil$, $T.d = O.d = 2$, and every transcript vector has the size the shape dictates (DEF-479) | a zero-round or over-long transcript |
| 1 | $\textsf{comA} = \textsf{Commit}(A)$, same for B, C | split-brain (a proof over other arrays) |
| 2 | $(\gamma, \delta) = \textsf{FS}(\textsf{comA}, \textsf{comB}, \textsf{comC}, r, c, k)$ | challenge tampering |
| 3 | $\textsf{claim} = \sum_{i,l}\gamma^i\delta^l C_{il}$ | output substitution |
| 4 | sum-check: every round's three checks and the final check | wrong result (§2 deviation lemma) |
| 5 | the PCS opening at $T.r$ is internally consistent and its $f_a, f_b$ equal the transcript's | opening/transcript split |
| 6 | $T.f_a = \tilde a(T.r)$, $T.f_b = \tilde b(T.r)$, with $a, b$ folded from the verifier's **own** $A, B$ | faked witness |

| 7 | **the direct check** (DEF-479): $C\mathbf{x} = A(B\mathbf{x})$ with $\mathbf{x} \in \mathbb{F}_p^{c}$ derived by SHA-256 from $\textsf{comA}, \textsf{comB}, \textsf{comC}, r, c, k$ (`HSM_FREIVALDS_SEED_v1`, `HSM_FREIVALDS_CHAL_v1`, rejection-sampled) | a wrong output — independently of the sum-check and of Poseidon |

Step 6 is the binding that makes the whole chain about *these* matrices: the verifier recomputes $a, b$ itself.
Step 7 is the check the review asked for: while the verifier holds $A$, $B$ and $C$ it checks the product
directly. Acceptance of a wrong output now requires two independent failures. The sum-check remains as the
path for a verifier that no longer holds the matrices (a succinct commitment, not yet built).

---

## 6. The wire format (proofserde v1)

One contiguous little-endian blob. Field elements are 32-byte canonical LE (a value $\ge p$ is a parse refusal):

```
u8   0x01
u32  rows, cols, inner
fe   comA, comB, comC, gamma, delta, claim            (6 × 32)
u32  T.nv, T.d                                        (T.d must be 2; T.nv = ceil(log2 inner), ≤ 24)
fe   T.claims[0..nv]                                  (nv + 1)
fe   T.evals[0..nv-1][0..2]                           (3 nv)
fe   T.r[0..nv-1]                                     (nv)
fe   T.fa, T.fb
u32  O.nv, O.d                                        (O.d = 2, O.nv = T.nv)
fe   O.claims[0..nv], O.evals[0..nv-1][0..2], O.fa, O.fb
```

Total length $= 221 + 32\,(9\,\textsf{nv} + 6)$ bytes, a pure function of the shape (DEF-432). A blob of any
other length, with any trailing byte, or with a transcript round count that disagrees with `inner` is refused
before any allocation.

---

## 7. Soundness budget

Full derivation and the re-derivation script: `scripts/p21_soundness_budget.py` (outside the repo, in the
workspace `scripts/` directory — the numbers below are its output).

| Term | Bound at $n = 256$ | Dominated by |
|---|---|---|
| Wrong output passes §2 | $(r + c - 2)/p = 510/p \approx 2^{-245}$ at $256^2$ (corrected, DEF-458) | field size |
| Sum-check rounds | $2\nu/p = 16/p \approx 2^{-250}$ | field size |
| Commitment collision | $2^{-128}$ | **the binding assumption** |
| Hash-to-field bias | none (uniform on $[0,p)$) | — |
| Repeated attempts ($Q = 2^{40}$) | multiplies the sum | — |

**The system's security claim is 128 bits, not 255.** Every algebraic term is far below the collision
resistance of the array commitment, and the commitment is what binds a proof to its matrices. A reviewer
should treat the Poseidon/SHA-256 collision bound as the number to attack.

**Assumptions made:** (A1) Poseidon-3 with the stated parameters is collision resistant to 128 bits on the
domain-separated inputs used; (A2) SHA-256 is collision resistant to 128 bits (sha2 law only); (A3) the
Fiat–Shamir transform is sound in the random-oracle model for this transcript shape; (A4) the field is the
Pallas prime and the arithmetic is correct (DEC-090/105; the Python reference re-implements it).

**Not claimed:** that the construction is plausibly quantum-resistant; that the FS transcript's lack of a
running state has been independently reviewed; that the 128-bit claim survives a Poseidon cryptanalysis
that beats generic collision search. The system is **not** claimed secure against a prover who controls the
model registration (P2.2) — that is a demand-policy question outside this document.

---

## 8. Golden vectors and the independent verifier

`tools/poseidon_vectors` writes every constant and known-answer vector as JSON (the field, the Poseidon
round constants and MDS matrix, all 37 domain IVs, `Poseidon3` outputs, sponge and sha2 commitments, FS
challenge vectors, full GEMM proofs at $n = 8, 16$, and the decree-digest map). The Python reference verifier
(`reference_verifier.py selftest`) must pass on every vector; the C++ and Python verifiers must agree on
every mutated proof (`mutation_campaign.py`). A change to any constant or law in this document requires
regenerating the vectors and re-running both.

## 9. Change log

- P21 (DEF-447): first written specification. The challenge law `sha2` (DEF-446) was specified in P20; the
  transcript-binding observation (§4.3) and the 128-bit claim (§7) are new in P21.
- P22 (DEF-458): the wrong-output bound corrected from $16/p$ to $(r+c-2)/p = 510/p$ at $n=256$ (the
  external review's finding); the Python reference verifier's missing initial-claim check (DEF-457) and the
  coordinated-attack class that catches it.
- P25 (DEF-478, DEF-479): the external review of 2027-01-02 showed that the challenge law of §4.2 let a
  prover who knew $\gamma$ choose a wrong output with the same fold (two attacks, reproduced on the main
  branch, full credit). Both challenges now derive from all three commitments. The verifier gained the
  transcript-shape gate (step 0b) and the direct product check (step 7). The golden vectors and the Python
  reference verifier were regenerated to this law. No human cryptographer has reviewed this document.
