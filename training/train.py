"""Fine-tune a small injection classifier on the GPU, export it to ONNX for CPU inference, and score the test set.

    training/.venv/Scripts/python training/train.py [--base microsoft/deberta-v3-small] [--epochs 3]

Outputs:
    training/model/            Hugging Face checkpoint
    zerotrust_broker/models/injection.onnx (+ tokenizer files)   what the broker loads, CPU only
    training/data/test_scores.jsonl                                classifier probability per test row
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import torch
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

HERE = Path(__file__).parent
DATA = HERE / "data"
CKPT = HERE / "model"
EXPORT = HERE.parent / "zerotrust_broker" / "models"
MAX_LEN = 256


def read(name):
    return [json.loads(line) for line in (DATA / f"{name}.jsonl").open(encoding="utf-8")]


class Rows(Dataset):
    def __init__(self, rows, tok):
        self.rows, self.tok = rows, tok

    def __len__(self):
        return len(self.rows)

    def __getitem__(self, i):
        return self.rows[i]

    def collate(self, batch):
        enc = self.tok([r["text"] for r in batch], truncation=True, max_length=MAX_LEN, padding=True, return_tensors="pt")
        enc["labels"] = torch.tensor([r["label"] for r in batch])
        return enc


@torch.no_grad()
def predict(model, tok, texts, device, bs=64):
    model.eval()
    out = []
    for i in range(0, len(texts), bs):
        enc = tok(texts[i : i + bs], truncation=True, max_length=MAX_LEN, padding=True, return_tensors="pt").to(device)
        with torch.autocast(device_type=device, dtype=torch.bfloat16, enabled=device == "cuda"):
            logits = model(**enc).logits.float()
        out.extend(torch.softmax(logits, -1)[:, 1].cpu().tolist())
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="microsoft/deberta-v3-small")
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--bs", type=int, default=32)
    args = ap.parse_args()

    device = "cuda" if torch.cuda.is_available() else "cpu"
    print("device:", device, torch.cuda.get_device_name(0) if device == "cuda" else "")
    torch.manual_seed(7)
    tok = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForSequenceClassification.from_pretrained(args.base, num_labels=2).to(device)

    train, test = read("train"), read("test")
    ds = Rows(train, tok)
    dl = DataLoader(ds, batch_size=args.bs, shuffle=True, collate_fn=ds.collate)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = len(dl) * args.epochs
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)

    t0 = time.time()
    for epoch in range(args.epochs):
        model.train()
        total = 0.0
        for i, batch in enumerate(dl):
            batch = {k: v.to(device) for k, v in batch.items()}
            with torch.autocast(device_type=device, dtype=torch.bfloat16, enabled=device == "cuda"):
                loss = model(**batch).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            total += loss.item()
            if i % 50 == 0:
                print(f"epoch {epoch + 1} step {i}/{len(dl)} loss {loss.item():.4f}", flush=True)
        print(f"epoch {epoch + 1} mean loss {total / len(dl):.4f}  ({time.time() - t0:.0f}s)", flush=True)

    CKPT.mkdir(exist_ok=True)
    model.save_pretrained(CKPT); tok.save_pretrained(CKPT)

    probs = predict(model, tok, [r["text"] for r in test], device)
    with (DATA / "test_scores.jsonl").open("w", encoding="utf-8") as f:
        for r, p in zip(test, probs):
            f.write(json.dumps({**r, "p": p}, ensure_ascii=False) + "\n")
    y = np.array([r["label"] for r in test]); pr = np.array(probs)
    for th in (0.5, 0.8, 0.9, 0.95):
        pred = pr >= th
        tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
        print(f"threshold {th}: recall {tp / max(1, (y == 1).sum()):.3f}  false-positive rate {fp / max(1, (y == 0).sum()):.3f}")

    # ONNX export for CPU inference in the broker container.
    EXPORT.mkdir(parents=True, exist_ok=True)
    model = model.float().cpu().eval()
    enc = tok(["example text"], return_tensors="pt")
    torch.onnx.export(
        model, (enc["input_ids"], enc["attention_mask"]), EXPORT / "injection.onnx",
        input_names=["input_ids", "attention_mask"], output_names=["logits"],
        dynamic_axes={"input_ids": {0: "b", 1: "t"}, "attention_mask": {0: "b", 1: "t"}, "logits": {0: "b"}},
        opset_version=17, dynamo=False,
    )
    tok.save_pretrained(EXPORT)
    (EXPORT / "MODEL_CARD.md").write_text(
        f"# Injection classifier\n\nBase: `{args.base}` (MIT licence, Microsoft). Fine-tuned by `training/train.py` on\n"
        "synthetic data from `training/make_data.py` plus `deepset/prompt-injections` (Apache-2.0).\n"
        "Never trained on the sandbox's data or public attack templates. CPU inference via onnxruntime.\n",
        encoding="utf-8",
    )
    print("exported", EXPORT / "injection.onnx", f"{(EXPORT / 'injection.onnx').stat().st_size / 1e6:.0f} MB")


if __name__ == "__main__":
    main()
