# Research integration and evidence register

Inspected on 18 November 2026 through the VS Code integrated browser only.
This is an implementation evidence register, not a completed security-detection study.

## Model choices and license evidence

The supplied blueprint specifies these four candidates; they were not substituted.
Each official model card currently displays `apache-2.0`:

| Candidate | Inspected primary evidence |
| --- | --- |
| Qwen2.5-1.5B-Instruct | https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct |
| TinyLlama-1.1B-Chat | https://huggingface.co/TinyLlama/TinyLlama-1.1B-Chat-v1.0 |
| SmolLM2-1.7B-Instruct | https://huggingface.co/HuggingFaceTB/SmolLM2-1.7B-Instruct |
| Qwen2.5-0.5B-Instruct | https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct |

**Source-count limitation:** one authoritative model-card source was inspected for
each candidate's license, not three independent sources per model. The license
assessment is therefore provisionally supported, not legal advice or a complete
redistribution review. Review the LICENSE file at the exact model commit you choose.
No weights, tokenizer files or adapters are redistributed in this release.
The optional experiment requires explicit license acceptance and exact commit SHAs.

The Qwen 0.5B card reports approximately 0.49B parameters and warns that Transformers
older than 4.37 cannot recognize its model type. This is primary-source guidance,
not proof that the entire pinned optional dependency stack works on a specific T4.

## QLoRA design

Inspected sources supporting the frozen low-bit base plus trainable adapter design:

1. Original QLoRA paper, 23 May 2023:
   https://arxiv.org/abs/2305.14314
   Describes frozen 4-bit base weights, low-rank adapters, NF4 and double quantization.
2. Transformers bitsandbytes documentation:
   https://huggingface.co/docs/transformers/quantization/bitsandbytes
   Documents NF4, nested quantization, supported hardware and that 4/8-bit training
   trains additional parameters. Warns that `device_map="auto"` is for inference.
3. PEFT quantization guide:
   https://huggingface.co/docs/peft/developer_guides/quantization
   Documents k-bit preparation and applying PEFT adapters to quantized models.

These are three inspected technical sources, but the two Hugging Face guides are
from the same organization and overlap the same implementation. They are not three
independent replications of a T4 experiment. Exact candidate VRAM requirements,
CUDA/driver compatibility, training quality and the optional package combination
remain **unverified on this machine**. Sequential loading, conservative context,
small batches and cleanup reduce risk; they do not guarantee fit or training quality.

### Video and community checks

- Searched YouTube for QLoRA/T4/small-model training.
- Reviewed the built-in transcript of Mark Hennings, *LoRA & QLoRA Fine-tuning
  Explained In-Depth*, published 15 December 2023:
  https://www.youtube.com/watch?v=t1caDsMzWBk
- First attempted TubeTranscript's extractor:
  https://tubetranscript.com/features/youtube-transcript-extractor/
  The inspected page exposed extension/marketing content but no usable extraction
  form, so YouTube's built-in Show transcript was used instead.
- Transcript around 08:04 explains 4-bit quantization and memory savings; around
  09:22 discusses adapter coverage and rank. These are educational explanations,
  not candidate benchmarks. Its suggestion that original precision can simply be
  recovered is an overstatement: quantization is not generally lossless. The paper
  reports task-performance observations, not exact restoration of every original
  weight. No lossless-recovery claim is used in the code or product.
- Checked r/LocalLLaMA search for QLoRA/T4 experiences:
  https://www.reddit.com/r/LocalLLaMA/search/?q=QLoRA%20T4%20small%20model&restrict_sr=1
  Reddit returned a network-security block (403). No Reddit posts were inspected,
  and no anecdotal claims were treated as evidence. The block was not bypassed.
- Initial Google search navigation aborted; official primary sources and YouTube
  were used instead. No search-engine AI overview was available for validation.

## What is and is not measured

The automated training integration test uses a small generated dataset to verify
split isolation, held-out-label exclusion, artifact export, checksum validation,
and inference compatibility. A one-epoch synthetic GRU CPU test additionally verifies
training, export, warm-up handling and online adapter inference with PyTorch 2.9.1+cpu.
These metrics are not a CSE-CIC-IDS2018 result or a T4 benchmark.

The shared training runner implements chronological/group splits, training-only
preprocessing, class-weighted Random Forest, benign-trained Isolation Forest,
validation-derived anomaly thresholds, optional grouped GRU training, binary AUC,
per-class metrics, operational timing and same-scope ablations. Rules ablation is
explicitly unavailable without semantically equivalent normalized features.

Human LLM usefulness, unsupported-claim rate and semantic faithfulness remain null
until reviewed; valid JSON with valid event IDs is not proof of factual support.
LANL validation, true novel-attack robustness and live concept drift are not measured.
No guaranteed zero-day detection, prevention or production-readiness claim is made.
