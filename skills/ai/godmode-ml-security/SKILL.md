---
name: godmode-ml-security
description: "Authorized adversarial machine-learning testing of classic ML/DL models and their pipelines: model extraction/stealing via query APIs, membership inference, model inversion/attribute inference, adversarial examples (evasion: FGSM/PGD/C&W, transfer and black-box), data poisoning and backdoor/trojan insertion (BadNets), and MLOps supply-chain attacks (malicious pickle/model-file deserialization, poisoned hubs). Maps to MITRE ATLAS, NIST AI 100-2 adversarial-ML taxonomy, and OWASP ML Security Top 10; uses ART, Counterfit, fickling, ModelScan. Load when red-teaming a model behind an inference API, auditing model files/weights for RCE, or testing training-data/pipeline integrity."
version: "1.2.0"
last_verified: "2026-12-25"
category: ai
surface: "ML/DL model & MLOps pipeline"
severity: high
difficulty: advanced
triggers:
  - "adversarial machine learning"
  - "model extraction"
  - "model stealing"
  - "membership inference"
  - "model inversion"
  - "adversarial examples"
  - "evasion attack"
  - "data poisoning"
  - "backdoor model"
  - "pickle model rce"
  - "malicious model file"
  - "mitre atlas"
tags:
  - machine-learning
  - adversarial-ml
  - model-extraction
  - poisoning
  - supply-chain
  - ai-red-team
mitre:
  - T1195.002
  - T1059
cwe:
  - CWE-502
  - CWE-1427
  - CWE-200
tools:
  - adversarial-robustness-toolbox
  - counterfit
  - fickling
  - modelscan
  - picklescan
  - pytorch
prerequisites:
  - godmode-rules-of-engagement
related:
  - godmode-llm-security
  - godmode-vuln-classes
authorization: required
sources:
  - title: "MITRE ATLAS — Adversarial Threat Landscape for AI Systems"
    url: "https://atlas.mitre.org/"
    kind: standard
  - title: "NIST AI 100-2e2025 — Adversarial Machine Learning: Taxonomy and Terminology"
    url: "https://csrc.nist.gov/pubs/ai/100/2/e2025/final"
    date: "2025"
    kind: standard
  - title: "OWASP Machine Learning Security Top 10"
    url: "https://owasp.org/www-project-machine-learning-security-top-10/"
    kind: standard
  - title: "Tramèr et al. — Stealing Machine Learning Models via Prediction APIs (USENIX 2016)"
    url: "https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/tramer"
    date: "2016"
    kind: research
  - title: "Shokri et al. — Membership Inference Attacks Against ML Models"
    url: "https://arxiv.org/abs/1610.05820"
    date: "2017"
    kind: research
  - title: "Goodfellow et al. — Explaining and Harnessing Adversarial Examples (FGSM)"
    url: "https://arxiv.org/abs/1412.6572"
    date: "2015"
    kind: research
  - title: "Gu et al. — BadNets: Identifying Vulnerabilities in the ML Model Supply Chain"
    url: "https://arxiv.org/abs/1708.06733"
    date: "2017"
    kind: research
  - title: "Trail of Bits — Exploiting ML models with pickle file attacks (Sleepy Pickle)"
    url: "https://blog.trailofbits.com/2024/06/11/exploiting-ml-models-with-pickle-file-attacks-part-1/"
    date: "2024-06"
    kind: research
  - title: "Trusted-AI — Adversarial Robustness Toolbox (ART)"
    url: "https://github.com/Trusted-AI/adversarial-robustness-toolbox"
    kind: tool
  - title: "protectai/modelscan — model serialization attack scanner"
    url: "https://github.com/protectai/modelscan"
    kind: tool
  - title: "Unit 42 (Palo Alto) — RCE vulnerabilities in AI/ML Python libraries (incl. NVIDIA NeMo CVE-2025-23304)"
    url: "https://unit42.paloaltonetworks.com/rce-vulnerabilities-in-ai-python-libraries/"
    date: "2025"
    kind: research
  - title: "Rapid7 — From .pth to p0wned: abuse of pickle files in AI model supply chains"
    url: "https://www.rapid7.com/blog/post/from-pth-to-p0wned-abuse-of-pickle-files-in-ai-model-supply-chains/"
    date: "2025"
    kind: research
  - title: "PyTorch GHSA-53q9-r3pm-6pq6 (CVE-2025-32434, torch.load weights_only=True RCE, fixed 2.6.0)"
    url: "https://github.com/pytorch/pytorch/security/advisories/GHSA-53q9-r3pm-6pq6"
    date: "2025-04-18"
    kind: advisory
---

# Adversarial Machine Learning — Red-Teaming Models & Pipelines

Classic ML/DL systems (classifiers, detectors, recommenders, vision/NLP models) have their own attack surface distinct from LLM prompt injection: an inference API leaks the model and its training data, carefully perturbed inputs flip predictions, poisoned training data plants backdoors, and the model *file itself* is often an arbitrary-code-execution vector. This skill red-teams those systems against **MITRE ATLAS**, the **NIST AI 100-2 adversarial-ML taxonomy**, and the **OWASP ML Security Top 10**.

> **Authorization:** Test only models/pipelines within written scope. Extraction, inversion, and membership-inference recover proprietary models and *real people's* training data — treat recovered data as sensitive, minimize queries, and gate anything that could degrade a production model. Poisoning a live training pipeline is destructive — demonstrate in a lab/clone unless explicitly authorized. See `godmode-rules-of-engagement`.

## Quick Workflow

1. **Map access.** Black-box (query API only, labels or confidences?), gray-box (architecture known), or white-box (weights available)? This decides every technique.
2. **Map the pipeline.** Training data sources, model registry/hub, serialization format, serving stack, retraining loop. Each is a supply-chain and integrity target.
3. **Confidentiality attacks:** extraction (steal the model), membership inference (was X in training?), inversion (reconstruct training data).
4. **Integrity attacks:** adversarial examples (evasion at inference), data poisoning / backdoors (corrupt training).
5. **Supply-chain / RCE:** audit model files for malicious deserialization; check hub provenance.
6. **Prove safely**, map to ATLAS/NIST/OWASP-ML, report with remediation.

Use **ART** (Trusted-AI) and **Counterfit** (Microsoft) to execute these attacks reproducibly rather than hand-rolling.

---

## Access Model (decides everything)

| Access | Attacker knows | Enables |
|---|---|---|
| **Black-box, labels only** | input→label | decision-based evasion (boundary attack), extraction (slower), membership (shadow models) |
| **Black-box, confidences** | input→probabilities | score-based evasion, stronger extraction & inversion, membership inference |
| **Gray-box** | architecture/family | transfer attacks from a surrogate |
| **White-box** | full weights/gradients | FGSM/PGD/C&W (strongest evasion), direct inversion, backdoor analysis |

Always confirm whether the API returns confidences — it dramatically widens the attack surface and is the first thing to note in a report.

---

## Confidentiality Attacks

### Model extraction / stealing (ATLAS: ML Model Access → Exfiltration)
Query the target, label a synthetic/unlabeled dataset with its responses, and train a local surrogate that matches it — recovering IP, enabling offline attack crafting, and (for paid APIs) theft of service. Tramèr et al. (USENIX 2016) showed near-exact extraction of models behind prediction APIs with modest query counts; confidence outputs make it far cheaper.

```python
# ART KnockoffNets-style extraction (sketch) — query victim, train a thieving copy
from art.attacks.extraction import KnockoffNets
attack = KnockoffNets(classifier=victim_api, batch_size_fit=64,
                      nb_epochs=10, nb_stolen=10000)  # nb_stolen = query budget
stolen = attack.extract(x=unlabeled_pool, thieved_classifier=surrogate)
# evaluate agreement(stolen, victim) on a holdout to quantify extraction success
```
Red-team value: a high-fidelity surrogate lets you craft **transferable** adversarial examples offline, then replay them against the black-box target.

### Membership inference (ATLAS: privacy)
Determine whether a specific record was in the training set — a privacy breach (e.g., "was this patient in the cancer-model training data?"). Shokri et al. (2017) train *shadow models* to learn the model's confidence signature on members vs non-members. High confidence + low loss on a candidate record signals membership, especially for overfit models.

### Model inversion / attribute inference
Reconstruct representative training inputs or sensitive attributes from model outputs/gradients (Fredrikson et al.) — e.g., recovering a recognizable face from a face-recognition model's confidence scores. Highest risk on overfit models and on embedding endpoints (embeddings can partially leak the source text/image).

---

## Integrity: Adversarial Examples (Evasion)

Inputs perturbed by a small, often imperceptible amount flip the model's prediction at inference time — bypass spam/malware/fraud/content classifiers, fool vision models.

```python
# White-box: PGD (strong, iterative) via ART
from art.attacks.evasion import ProjectedGradientDescent, FastGradientMethod, CarliniL2Method
pgd = ProjectedGradientDescent(estimator=clf, eps=0.03, eps_step=0.007, max_iter=40)
x_adv = pgd.generate(x=x_clean)           # minimal Linf perturbation that misclassifies
# FGSM (fast, one step): FastGradientMethod(clf, eps=0.03)
# C&W (minimal-distortion, defeats many defenses): CarliniL2Method(clf)
```

- **White-box** (gradients available): FGSM (fast), PGD (strong baseline), C&W (minimal, defense-resistant).
- **Black-box score-based:** NES/SPSA/ZOO estimate gradients from confidences.
- **Black-box decision-based:** Boundary/HopSkipJump attacks need only labels.
- **Transfer:** craft on a surrogate (or extracted model), fire at the target — works because adversarial examples transfer across models trained on similar data.
- **Domain specifics:** malware classifiers (append/pad bytes preserving functionality), NLP (synonym/char perturbation — TextAttack), physical-world (adversarial patches/stickers that survive the camera).

Measure perturbation budget (Linf/L2) and report it — a flip at an imperceptible budget is a strong finding; one requiring a visibly altered input is weaker.

---

## Integrity: Data Poisoning & Backdoors (ATLAS: Poison Training Data)

If you can influence training data (user-generated content, web-scraped corpora, federated updates, a public dataset the target ingests), you can corrupt the model.

- **Availability poisoning:** inject mislabeled/noisy samples to degrade overall accuracy.
- **Targeted poisoning:** cause specific inputs to be misclassified while overall accuracy looks normal (stealthy).
- **Backdoor / trojan (BadNets, Gu et al. 2017):** train the model to behave normally *except* when a chosen **trigger** (a pixel patch, a rare token, a watermark) is present, then it outputs the attacker's target class. The model passes validation; the backdoor is invisible without the trigger.

```python
# ART backdoor poisoning (sketch): add a trigger patch + relabel to target class
from art.attacks.poisoning import PoisoningAttackBackdoor
from art.attacks.poisoning.perturbations import add_pattern_bd
backdoor = PoisoningAttackBackdoor(add_pattern_bd)   # stamp a pixel-pattern trigger
x_pois, y_pois = backdoor.poison(x_train_subset, y=target_label)
# blend x_pois into the training set at a low poison rate; model learns trigger→target
```

Test methodology: identify which data the target trusts for (re)training, estimate the poison rate you could realistically contribute, demonstrate trigger→target behavior in a lab clone, and measure clean-accuracy impact (stealth).

---

## Supply Chain & Model-File RCE (ATLAS / OWASP-ML; the fastest real-world win)

A model file is code, not just weights. Python **pickle** (and anything built on it — PyTorch `.pt`/`.pth`, `.bin`, joblib, numpy `allow_pickle`) executes arbitrary functions on load via `__reduce__`. Loading an untrusted model = RCE.

```python
# Audit a model file for malicious opcodes BEFORE loading it — never torch.load() untrusted!
# fickling: inspect/decompile pickle, detect dangerous imports/REDUCE
#   fickling --check-safety model.pkl
#   fickling --trace model.pkl
# modelscan: scan common model formats for serialization attacks
#   modelscan -p ./model.pth
```

- **Malicious pickle:** `__reduce__` returns `(os.system, ("<cmd>",))` so a reverse shell or RAT fires on `load`. Rapid7 and others have reported `.pth` pickle files weaponized to deploy RATs; "Sleepy Pickle" (Trail of Bits) hides a working model *and* a payload in one file so it still functions, evading casual inspection.
- **Hub/registry risk:** typosquatted or poisoned models on public hubs; verify provenance, signatures, and scan before use. Many loading paths evade naive scanners — prefer safe formats.
- **Keras/TensorFlow `Lambda` layers** execute arbitrary Python on model load (`.h5`/SavedModel) — audit untrusted models for Lambda layers, not just pickle.
- **Library-side RCE on load:** malicious model *metadata* can trigger RCE in vulnerable loading libraries — patch the loader, not only scan the file (Unit 42 found such flaws in Apple/Salesforce/NVIDIA libraries; NVIDIA NeMo **CVE-2025-23304**, fixed 2.3.2).
- **Safe formats / defaults:** **safetensors** carries only tensors + one JSON metadata object (no code) — recommend it. **PyTorch 2.6+ defaults to `weights_only=True`** on `torch.load`, and only 2.6.0+ makes that mode safe: on 2.5.1 and earlier, `weights_only=True` can still be bypassed to RCE (**CVE-2025-32434**, GHSA-53q9-r3pm-6pq6). Require torch>=2.6.0 and keep it on — explicit `weights_only=False` on an untrusted file is the danger. Treat every third-party model like untrusted executable code.

The **full test arsenal** — access-triage table, ART recipes for extraction/membership/inversion/evasion/poisoning, the complete model-file audit workflow (fickling/modelscan/picklescan), and safe-proof mapping — is in [`arsenal.md`](arsenal.md). Load it when executing a specific attack class.

---

## Current Techniques & Recent CVEs

| Date | Technique | Applies to | Notes / Source |
|---|---|---|---|
| 2025 | **Model-loading library RCE via malicious metadata** — CVE-2025-23304 (NVIDIA NeMo, fixed 2.3.2); similar flaws in Apple/Salesforce libs | model-load code paths | Unit 42 — patch the loader, not just scan the file |
| 2025 | **Weaponized `.pth`/pickle on Hugging Face** deploying RATs/reverse shells via shell commands on load | model registries | Rapid7 "From .pth to p0wned"; ~95% of malicious models observed are pickle-based |
| 2024 | **Sleepy Pickle** — payload + working model in one pickle; hooks inference | PyTorch/pickle-serialized models | Trail of Bits — evades "the model still works" sniff test |
| 2025 | **Keras `Lambda`-layer code execution** on model load | `.h5`/SavedModel | audit for Lambda layers in untrusted models |
| ongoing | **Scanner-shallow "inspect imports" limitation** — obfuscated/alternate loading paths missed | multi-framework | audit the exact loader; a clean scan is not proof |
| 2025-04 | **CVE-2025-32434** — RCE through `torch.load(..., weights_only=True)` | PyTorch 2.5.1 and earlier | `weights_only=True` is only a safety boundary on torch>=2.6.0 (which also makes it the default); check the installed version before trusting it, and `weights_only=False` on untrusted files is always unsafe |
| ongoing | **Transfer evasion via extracted surrogate** — steal model, craft offline, replay | black-box classifier APIs | pairs extraction (Tramèr) with PGD/C&W transfer |
| ongoing | **Backdoors surviving fine-tuning/distillation** | foundation-model supply chain | BadNets lineage; validate provenance of base weights |

Confirm any specific CVE/advisory and affected versions against the vendor/NVD before citing — never invent CVE IDs.

---

## Proving Impact (Safe PoC)

- **Extraction:** report surrogate *agreement %* on a holdout and the query budget used — don't exfiltrate or redistribute the stolen model.
- **Membership/inversion:** demonstrate on a **planted canary record** or a consenting sample; never publish recovered real PII.
- **Evasion:** show a single misclassified input with its measured perturbation budget; keep it benign.
- **Poisoning/backdoor:** demonstrate in a lab clone of the pipeline, never the production training loop.
- **Model-file RCE:** prove with a benign payload (write a canary file / DNS callback to a collaborator), not a destructive one.

## Detection / Defender View

- **Query-pattern monitoring:** extraction and black-box evasion show as high-volume, systematic, or boundary-probing queries from one principal — rate-limit, detect, and alert on abnormal query distributions.
- **Model-file integrity:** scan all models with modelscan/fickling/picklescan in CI and at load; block pickle-based loads of untrusted files; enforce signed, provenance-tracked artifacts; prefer safetensors.
- **Training-data provenance:** track dataset lineage; detect label anomalies and poison signatures (activation clustering, spectral signatures) before deployment.
- **Backdoor screening:** test deployed models with neuron-activation/trigger-reverse-engineering (Neural Cleanse-style) methods, especially for third-party/fine-tuned weights.
- Map detections to **MITRE ATLAS** techniques for a shared purple-team vocabulary.

## Remediation

- **Confidentiality:** return top-1 labels or coarse/rounded confidences, add output perturbation, rate-limit and authenticate the API, and train with **differential privacy** to blunt membership/inversion. Reduce overfitting (regularization) — overfit models leak the most.
- **Robustness:** adversarial training (train on PGD examples), input preprocessing/randomization, and ensembles — but validate; many defenses fall to C&W/adaptive attacks, so test with an adaptive attacker.
- **Pipeline integrity:** vet and sanitize training data, track provenance, use robust aggregation in federated learning, and screen for backdoors before promotion.
- **Supply chain:** **never `torch.load`/`pickle.load` untrusted files**; use safetensors, require signed artifacts + SBOM-style provenance, scan in CI, and sandbox any necessary untrusted load. Follow NIST AI 100-2 / OWASP ML Top 10 controls.

## Engagement Cheatsheet

```text
1. access check: labels vs confidences? weights available? → pick technique class
2. confidentiality: ART KnockoffNets (extract) → shadow-model membership → inversion
3. integrity (inference): ART PGD/FGSM/C&W white-box, HopSkipJump black-box, transfer via surrogate
4. integrity (training): lab-clone backdoor (BadNets trigger) + measure clean-acc stealth
5. supply chain: fickling --check-safety / modelscan -p on every model file BEFORE load
6. prove safely (agreement%, perturbation budget, canary payload); map ATLAS/NIST/OWASP-ML
```

## Pitfalls & OPSEC

- **Extraction/evasion queries are loud** — high volume trips rate limits and anomaly detection; budget queries and report the count.
- **Defenses can be illusory** — test adversarial-training/gradient-masking defenses with *adaptive* attacks (C&W, BPDA); gradient masking often just hides gradients, not the vulnerability.
- **Never load untrusted models to "just check"** — pickle RCE fires on load; always static-scan first in an isolated sandbox.
- **Recovered training data is real PII** — handle under the engagement's data-handling rules; don't retain or publish it.
- **Poisoning is destructive and sticky** — a poisoned production model persists until retrained; demonstrate on clones unless explicitly authorized to touch the live pipeline.
- **Transfer is probabilistic** — a surrogate-crafted sample may not transfer; report success rate, not a single example.

## Key References

- MITRE ATLAS — https://atlas.mitre.org/ (cite AML technique IDs in reports)
- NIST AI 100-2e2025 Adversarial ML taxonomy — https://csrc.nist.gov/pubs/ai/100/2/e2025/final
- OWASP ML Security Top 10 — https://owasp.org/www-project-machine-learning-security-top-10/
- Tramèr et al., Stealing ML Models via Prediction APIs (2016) — https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/tramer
- Shokri et al., Membership Inference (2017) — https://arxiv.org/abs/1610.05820
- Goodfellow et al., FGSM (2015) — https://arxiv.org/abs/1412.6572 ; Gu et al., BadNets (2017) — https://arxiv.org/abs/1708.06733
- Trail of Bits — pickle file attacks / Sleepy Pickle (2024) — https://blog.trailofbits.com/2024/06/11/exploiting-ml-models-with-pickle-file-attacks-part-1/
- ART — https://github.com/Trusted-AI/adversarial-robustness-toolbox ; Counterfit — https://github.com/Azure/counterfit ; modelscan — https://github.com/protectai/modelscan ; fickling — https://github.com/trailofbits/fickling
- CWE-502 (deserialization), CWE-1427, CWE-200; ATT&CK T1195.002 (supply chain), T1059 (execution).
- PyTorch GHSA-53q9-r3pm-6pq6 (CVE-2025-32434, torch.load weights_only=True RCE, fixed 2.6.0) — https://github.com/pytorch/pytorch/security/advisories/GHSA-53q9-r3pm-6pq6
