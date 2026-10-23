# scripts/quantize_models_int8.py
"""
Quantizes Causant ONNX models to dynamic INT8.
Reduces model size by ~70% and accelerates CPU inference latency significantly.
"""

import os
import sys
import time
from pathlib import Path
from onnxruntime.quantization import quantize_dynamic, QuantType

def quantize_all():
    base_dir = Path(__file__).resolve().parents[1] / "models"
    models_to_quantize = [
        ("minilm-embedding-onnx", "model.onnx", "model_int8.onnx"),
        ("deberta-injection-onnx", "model.onnx", "model_int8.onnx")
    ]

    for folder, src_name, dst_name in models_to_quantize:
        src_path = base_dir / folder / src_name
        dst_path = base_dir / folder / dst_name

        if not src_path.exists():
            print(f"[-] Source model not found: {src_path}")
            continue

        print(f"[*] Quantizing {src_path} -> {dst_path}...")
        t0 = time.time()
        quantize_dynamic(
            model_input=str(src_path),
            model_output=str(dst_path),
            weight_type=QuantType.QInt8
        )
        t1 = time.time()
        src_size = os.path.getsize(src_path) / (1024 * 1024)
        dst_size = os.path.getsize(dst_path) / (1024 * 1024)
        print(f"[+] Done in {t1 - t0:.2f}s! Size: {src_size:.2f} MB -> {dst_size:.2f} MB ({100 * (1 - dst_size/src_size):.1f}% reduction)")

if __name__ == "__main__":
    quantize_all()
