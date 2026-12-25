"""纯标准库实现的逻辑回归（稀疏特征 + SGD + L2），模型存成可读 JSON。"""

from __future__ import annotations

import json
import math
import random
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


class LogisticModel:
    def __init__(self, weights: Optional[Dict[str, float]] = None, bias: float = 0.0,
                 meta: Optional[Dict] = None) -> None:
        self.weights: Dict[str, float] = dict(weights or {})
        self.bias: float = float(bias)
        self.meta: Dict = dict(meta or {})

    # ------------------------------------------------------------ 推理
    def score(self, feats: Dict[str, float]) -> float:
        return self.bias + sum(self.weights.get(k, 0.0) * v for k, v in feats.items())

    def predict(self, feats: Dict[str, float]) -> float:
        return _sigmoid(self.score(feats))

    def contributions(self, feats: Dict[str, float], top: int = 8) -> List[Tuple[str, float]]:
        """返回对得分正向贡献最大的特征及其贡献值。"""
        items = [(k, self.weights.get(k, 0.0) * v) for k, v in feats.items()]
        items = [it for it in items if it[1] > 0]
        items.sort(key=lambda x: x[1], reverse=True)
        return items[:top]

    # ------------------------------------------------------------ 训练
    @classmethod
    def train(
        cls,
        samples: Iterable[Tuple[Dict[str, float], int]],
        epochs: int = 15,
        lr: float = 0.08,
        l2: float = 1e-4,
        seed: int = 42,
        val_ratio: float = 0.15,
        prune_below: float = 1e-4,
    ) -> "LogisticModel":
        data = list(samples)
        rng = random.Random(seed)
        rng.shuffle(data)
        n_val = int(len(data) * val_ratio)
        val, train = data[:n_val], data[n_val:]

        w: Dict[str, float] = {}
        bias = 0.0
        for _epoch in range(epochs):
            rng.shuffle(train)
            for feats, y in train:
                z = bias + sum(w.get(k, 0.0) * v for k, v in feats.items())
                p = _sigmoid(z)
                err = y - p
                for k, v in feats.items():
                    w[k] = w.get(k, 0.0) + lr * (err * v - l2 * w.get(k, 0.0))
                bias += lr * err

        w = {k: v for k, v in w.items() if abs(v) >= prune_below}

        model = cls(w, bias)
        meta: Dict = {
            "trained_at": time.time(),
            "n_train": len(train),
            "n_val": len(val),
            "epochs": epochs,
            "vocab": len(w),
        }
        if val:
            tp = fp = fn = tn = 0
            for feats, y in val:
                pred = 1 if model.predict(feats) >= 0.5 else 0
                if pred == 1 and y == 1:
                    tp += 1
                elif pred == 1 and y == 0:
                    fp += 1
                elif pred == 0 and y == 1:
                    fn += 1
                else:
                    tn += 1
            acc = (tp + tn) / max(1, len(val))
            prec = tp / max(1, tp + fp)
            rec = tp / max(1, tp + fn)
            meta["metrics"] = {
                "accuracy": round(acc, 4),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            }
        model.meta = meta
        return model

    # ------------------------------------------------------------ 存取
    def to_dict(self) -> Dict:
        return {"version": 1, "bias": self.bias, "weights": self.weights, "meta": self.meta}

    @classmethod
    def from_dict(cls, data: Dict) -> "LogisticModel":
        return cls(data.get("weights") or {}, data.get("bias", 0.0), data.get("meta") or {})

    def save(self, path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
        return path

    @classmethod
    def load(cls, path) -> "LogisticModel":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)