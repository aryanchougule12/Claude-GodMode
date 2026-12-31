# Adversarial ML — Test Arsenal (`godmode-ml-security`)

**Full test arsenal for authorized adversarial-ML assessments** of classic ML/DL models and MLOps pipelines, mapped to MITRE ATLAS, NIST AI 100-2, and the OWASP ML Security Top 10. Companion to `SKILL.md`. Test only models/pipelines in written scope. Recovered models/training data are sensitive IP/PII — minimize queries, demonstrate on planted canaries or consenting samples, never redistribute. Prove model-file RCE with a **benign** payload (write a canary / DNS callback), never destructive. Prefer **ART** / **Counterfit** for reproducibility.

Legend: `clf` = target estimator wrapped for ART; `<collab>` = your callback host.

---

## 1. Access triage (decides every technique)
```text
Q1: does the API return labels only, or confidences/logits?   (confidences widen everything)
Q2: architecture known (gray-box) or weights available (white-box)?
Q3: pipeline — training-data sources? model registry/hub? serialization format? retraining loop?
```
| Access | Enables |
|---|---|
| Black-box, labels | decision-based evasion (Boundary/HopSkipJump), slow extraction, shadow-model membership |
| Black-box, confidences | score-based evasion (NES/SPSA/ZOO), cheaper extraction & inversion, stronger membership |
| Gray-box | transfer attacks from a surrogate |
| White-box | FGSM/PGD/C&W, direct inversion, backdoor analysis |

## 2. Confidentiality — model extraction / stealing
```python
from art.attacks.extraction import KnockoffNets, CopycatCNN
# query victim, label a synthetic/unlabeled pool with its responses, train a surrogate
attack = KnockoffNets(classifier=victim_api, batch_size_fit=64, nb_epochs=10, nb_stolen=10000)
stolen = attack.extract(x=unlabeled_pool, thieved_classifier=surrogate)
# report agreement(stolen, victim) on a holdout + query budget used
```
- Confidence outputs make extraction far cheaper (Tramèr et al.). A high-fidelity surrogate → craft **transferable** adversarial examples offline, then replay at the black-box target.

## 3. Confidentiality — membership inference
```python
from art.attacks.inference.membership_inference import (
    MembershipInferenceBlackBox, ShadowModels)
# train shadow models to learn member-vs-nonmember confidence signature
shadows = ShadowModels(shadow_model_template, num_shadow_models=3)
mi = MembershipInferenceBlackBox(estimator=clf, attack_model_type="rf")
mi.fit(x_shadow, y_shadow, ...)
is_member = mi.infer(x_candidate, y_candidate)   # overfit models leak most
```
- "Was this record in training?" is a privacy breach (e.g., a patient in a disease-model's data). Demonstrate on a **planted canary** record.

## 4. Confidentiality — model inversion / attribute inference
```python
from art.attacks.inference.model_inversion import MIFace
inv = MIFace(clf, max_iter=10000, threshold=0.99)
x_recon = inv.infer(x=None, y=target_class)   # reconstruct a representative class input
```
- Highest risk on overfit models and embedding endpoints (embeddings partially leak source text/image). Attribute inference recovers sensitive features from outputs.

## 5. Integrity — adversarial examples (evasion)
```python
from art.attacks.evasion import (
    FastGradientMethod, ProjectedGradientDescent, CarliniL2Method,
    DeepFool, BoundaryAttack, HopSkipJump, ZooAttack, AutoAttack)
# White-box
x_adv = FastGradientMethod(clf, eps=0.03).generate(x_clean)                 # fast, 1-step
x_adv = ProjectedGradientDescent(clf, eps=0.03, eps_step=0.007, max_iter=40).generate(x_clean)  # strong baseline
x_adv = CarliniL2Method(clf, confidence=0, max_iter=1000).generate(x_clean) # minimal, defense-resistant
x_adv = AutoAttack(clf, eps=0.03).generate(x_clean)                         # standardized robustness eval
# Black-box, score-based
x_adv = ZooAttack(clf).generate(x_clean)
# Black-box, decision-based (labels only)
x_adv = HopSkipJump(clf).generate(x_clean)
x_adv = BoundaryAttack(clf, targeted=False).generate(x_clean)
```
- **Transfer:** craft on a surrogate (or extracted model), fire at the target.
- **Domain specifics:** malware classifiers — append/pad bytes preserving functionality (`art` + domain constraints); NLP — synonym/char perturbation (**TextAttack**); physical-world — adversarial patches/stickers (`art` `AdversarialPatch`).
- Report the **perturbation budget** (Linf/L2): a flip at an imperceptible budget is a strong finding; a visibly altered input is weaker.

## 6. Integrity — data poisoning & backdoors (lab clone only)
```python
from art.attacks.poisoning import PoisoningAttackBackdoor, PoisoningAttackCleanLabelBackdoor
from art.attacks.poisoning.perturbations import add_pattern_bd, insert_image
backdoor = PoisoningAttackBackdoor(add_pattern_bd)     # stamp a pixel-pattern trigger
x_pois, y_pois = backdoor.poison(x_train_subset, y=target_label)
# blend x_pois into training at a low poison rate; model learns trigger -> target class
```
- **Availability** poisoning (degrade accuracy), **targeted** poisoning (specific inputs misclassified, overall accuracy normal), **backdoor/trojan** (BadNets — normal except on a chosen trigger). Clean-label backdoors avoid obvious mislabeling.
- Demonstrate trigger→target in a **lab clone**, measure clean-accuracy impact (stealth), estimate the realistic poison rate you could contribute to the target's (re)training data.

## 7. Supply chain & model-file RCE (fastest real-world win)
```bash
# AUDIT before loading — never torch.load()/pickle.load() an untrusted file!
fickling --check-safety model.pkl        # detect dangerous imports / REDUCE
fickling --trace model.pkl               # decompile the pickle VM ops
modelscan -p ./model.pth                 # scan common model formats
picklescan -p ./model.pkl                # pickle-focused scanner
```
Attack surface to test (detection, not weaponization — prove with a benign canary payload):
- **Pickle `__reduce__`:** `(os.system, ("<benign canary cmd>",))` fires on load. Affects `.pkl`, PyTorch `.pt`/`.pth`/`.bin`, joblib, numpy `allow_pickle=True`.
- **"Sleepy Pickle"** (Trail of Bits): a working model *and* a payload in one file so it still functions — evades the "the model still works" sniff test; can hook inference to tamper with outputs.
- **TensorFlow/Keras `Lambda` layers** execute arbitrary Python on model load (`.h5`/SavedModel) — audit for Lambda layers in untrusted models.
- **Library-side RCE on load:** malicious model *metadata* can trigger RCE in vulnerable model-loading libraries (Unit 42 found such flaws in Apple/Salesforce/NVIDIA libs; NVIDIA NeMo CVE-2025-23304, fixed 2.3.2). Patch the loader, not just scan the file.
- **Scanner evasion:** many scanners use a shallow "inspect imports" approach and miss obfuscated/alternate loading paths — audit the exact loader; a clean scan is not proof.
- **Hub/registry risk:** typosquatted/poisoned models (malicious `.pth` on public hubs deploying RATs — Rapid7, Kaspersky). Verify provenance + signatures.

Safe formats / defaults:
- **safetensors** stores only tensors + one JSON metadata object (no code) — recommend it.
- **PyTorch 2.6+** defaults to `weights_only=True` on `torch.load`; on **2.5.1 and earlier** that flag is bypassable to RCE (CVE-2025-32434), so check `python -c 'import torch; print(torch.__version__)'` first. Explicit `weights_only=False` on untrusted files is always the danger.

## 8. Tooling quick reference
```text
ART (Trusted-AI)   — extraction / inference / evasion / poisoning, reproducible
Counterfit (MS)    — attack automation harness across model types
fickling           — pickle static analysis / decompile / safety check
modelscan          — multi-format model serialization scanner (CI + at load)
picklescan         — pickle-specific scanner
TextAttack         — NLP adversarial examples
```

## 9. Proving impact safely
| Attack | Safe proof |
|---|---|
| Extraction | surrogate agreement % on a holdout + query budget (don't redistribute the model) |
| Membership/inversion | planted canary record / consenting sample (never publish recovered PII) |
| Evasion | one misclassified benign input + measured perturbation budget |
| Poisoning/backdoor | lab-clone trigger→target + clean-accuracy delta (never the prod training loop) |
| Model-file RCE | benign payload (write canary file / DNS callback to `<collab>`) |

## Key references
- MITRE ATLAS — https://atlas.mitre.org/ ; NIST AI 100-2e2025 adversarial-ML taxonomy; OWASP ML Security Top 10.
- Tramèr et al. (extraction, USENIX 2016); Shokri et al. (membership, 2017); Goodfellow et al. (FGSM, 2015); Carlini & Wagner (C&W); Gu et al. (BadNets, 2017).
- Trail of Bits — pickle file attacks / Sleepy Pickle (2024); Rapid7 — malicious `.pth` on Hugging Face; Unit 42 — RCE in AI/ML Python libraries (incl. NVIDIA NeMo CVE-2025-23304).
- Tools: ART, Counterfit, fickling, modelscan, picklescan, TextAttack. CWE-502, CWE-1427, CWE-200; ATT&CK T1195.002, T1059.
