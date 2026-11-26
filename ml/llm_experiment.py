"""Optional sequential GPU QLoRA experiment; never runs during application startup."""
import argparse
import gc
import hashlib
import json
import os
import time
from pathlib import Path

from .training import dump_json

CANDIDATES = {
    "Qwen2.5-1.5B-Instruct": "Qwen/Qwen2.5-1.5B-Instruct",
    "TinyLlama-1.1B-Chat": "TinyLlama/TinyLlama-1.1B-Chat-v1.0",
    "SmolLM2-1.7B-Instruct": "HuggingFaceTB/SmolLM2-1.7B-Instruct",
    "Qwen2.5-0.5B-Instruct": "Qwen/Qwen2.5-0.5B-Instruct",
}


def validate_example(row):
    if not isinstance(row.get("input"), dict) or not isinstance(row["input"].get("events"), list):
        raise ValueError("Expected reviewed structured input.events, not arbitrary CSV rows")
    evidence = {e["event_id"] for e in row["input"]["events"]}
    if not evidence or not row.get("instruction"):
        raise ValueError("Instruction and non-empty event evidence required")
    output = row["output"]
    if not isinstance(output, dict) or not isinstance(output.get("claims"), list):
        raise ValueError("Expected output.claims with text and event_ids")
    for claim in output["claims"]:
        if not isinstance(claim.get("text"), str) or not claim["text"].strip():
            raise ValueError("Every claim requires text")
        if not isinstance(claim.get("event_ids"), list) or not claim["event_ids"] or not set(claim["event_ids"]) <= evidence:
            raise ValueError("Every claim must cite only supplied evidence IDs")
    return row


def load_examples(path):
    return [validate_example(json.loads(line)) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def evidence_digest(row):
    return hashlib.sha256(json.dumps(row["input"], sort_keys=True).encode()).hexdigest()


def run(train_file, evaluation_file, output_dir, revisions, accepted_licenses=False, epochs=1):
    if not accepted_licenses:
        raise ValueError("Review model licenses and explicitly pass --accept-model-licenses")
    if not revisions or any(key not in CANDIDATES or len(revision) != 40 for key, revision in revisions.items()):
        raise ValueError("Provide exact 40-character model commit revisions keyed by candidate name")
    train, evaluation = load_examples(train_file), load_examples(evaluation_file)
    if not train or not evaluation:
        raise ValueError("Separate nonempty reviewed training and evaluation datasets are required")
    if {evidence_digest(r) for r in train} & {evidence_digest(r) for r in evaluation}:
        raise ValueError("Evidence overlap between training and evaluation")
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["DO_NOT_TRACK"] = "1"
    import torch
    from datasets import Dataset
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, Trainer, TrainingArguments
    if not torch.cuda.is_available():
        raise RuntimeError("QLoRA experiment requires supported NVIDIA CUDA GPU; app/demo does not")
    if not 1 <= epochs <= 10:
        raise ValueError("epochs must be between 1 and 10")
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    results = []
    for name, revision in revisions.items():
        model_id = CANDIDATES[name]
        tokenizer = AutoTokenizer.from_pretrained(model_id, revision=revision, trust_remote_code=False)
        if tokenizer.pad_token_id is None:
            tokenizer.pad_token = tokenizer.eos_token

        def messages(row):
            return [{"role": "user", "content": row["instruction"] + "\nReturn JSON with claims [{text, event_ids}], citing only provided evidence.\n" + json.dumps(row["input"])}]

        def encode(row):
            prompt = tokenizer.apply_chat_template(messages(row), tokenize=False, add_generation_prompt=True)
            prompt_ids = tokenizer(prompt, add_special_tokens=False)["input_ids"]
            answer_ids = tokenizer(json.dumps(row["output"]) + tokenizer.eos_token, add_special_tokens=False)["input_ids"]
            ids = prompt_ids + answer_ids
            if len(ids) > 1024:
                raise ValueError("Reviewed training example exceeds 1024 tokens; shorten it explicitly rather than truncating evidence")
            return {"input_ids": ids, "attention_mask": [1] * len(ids), "labels": [-100] * len(prompt_ids) + answer_ids}

        encoded = Dataset.from_list([encode(row) for row in train])
        def collate(rows):
            length = max(len(row["input_ids"]) for row in rows)
            return {key: torch.tensor([row[key] + [(-100 if key == "labels" else tokenizer.pad_token_id if key == "input_ids" else 0)] * (length - len(row[key])) for row in rows])
                    for key in ("input_ids", "attention_mask", "labels")}
        load_start = time.perf_counter()
        model = AutoModelForCausalLM.from_pretrained(
            model_id, revision=revision, trust_remote_code=False,
            quantization_config=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.float16, bnb_4bit_use_double_quant=True),
            device_map={"": 0},
        )
        load_seconds = time.perf_counter() - load_start
        model.config.use_cache = False
        model = prepare_model_for_kbit_training(model)
        model = get_peft_model(model, LoraConfig(r=8, lora_alpha=16, lora_dropout=.05, target_modules="all-linear", task_type="CAUSAL_LM"))
        directory = output / name
        trainer = Trainer(model=model, args=TrainingArguments(
            output_dir=str(directory), num_train_epochs=epochs, per_device_train_batch_size=1,
            gradient_accumulation_steps=8, learning_rate=2e-4, fp16=True, logging_steps=1,
            save_strategy="no", report_to=[], seed=42, gradient_checkpointing=True,
        ), train_dataset=encoded, data_collator=collate)
        trainer.train()
        model.save_pretrained(directory)
        tokenizer.save_pretrained(directory)
        model.eval(); model.config.use_cache = True
        valid, referenced, unsupported, total_claims = 0, 0, 0, 0
        outputs, durations = [], []
        for row in evaluation:
            prompt = tokenizer.apply_chat_template(messages(row), tokenize=True, add_generation_prompt=True, return_tensors="pt").to(model.device)
            if prompt.shape[1] > 1024:
                raise ValueError("Evaluation prompt exceeds 1024 tokens")
            start = time.perf_counter()
            with torch.no_grad():
                generated = model.generate(prompt, max_new_tokens=256, do_sample=False, pad_token_id=tokenizer.pad_token_id)
            durations.append(time.perf_counter() - start)
            raw = tokenizer.decode(generated[0, prompt.shape[1]:], skip_special_tokens=True)
            try:
                candidate = json.loads(raw)
                validate_example({**row, "output": candidate})
                valid += 1
                allowed = {e["event_id"] for e in row["input"]["events"]}
                for claim in candidate["claims"]:
                    total_claims += 1
                    references = claim["event_ids"]
                    referenced += len(references)
                    unsupported += sum(ref not in allowed for ref in references)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                candidate = None
            outputs.append({"output": raw, "schema_and_citations_valid": candidate is not None})
        result = {
            "candidate": name, "model_id": model_id, "revision": revision, "load_seconds": load_seconds,
            "training_examples": len(train), "evaluation_examples": len(evaluation),
            "structured_output_and_citation_validity": valid / len(evaluation),
            "unsupported_claim_rate": None, "evidence_faithfulness": None, "human_rated_usefulness": None,
            "limitation": "Citation validity does NOT establish semantic faithfulness. A blinded human review is required for these unmeasured metrics.",
            "mean_generation_seconds": sum(durations) / len(durations), "outputs": outputs,
            "peak_cuda_bytes": torch.cuda.max_memory_allocated(),
        }
        dump_json(directory / "evaluation.json", result)
        results.append(result)
        del trainer, model, tokenizer, encoded
        gc.collect(); torch.cuda.empty_cache(); torch.cuda.reset_peak_memory_stats()
    dump_json(output / "comparison.json", results)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", required=True)
    parser.add_argument("--evaluation", required=True)
    parser.add_argument("--revisions", required=True, help="JSON file: candidate name -> exact commit SHA")
    parser.add_argument("--output", default="ml/llm-results")
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--accept-model-licenses", action="store_true")
    args = parser.parse_args()
    run(args.train, args.evaluation, args.output, json.loads(Path(args.revisions).read_text()),
        args.accept_model_licenses, args.epochs)
