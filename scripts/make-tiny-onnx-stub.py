#!/usr/bin/env python3
"""Build a tiny ONNX classifier used only by CI. Token id 100 means injection."""

from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "fixtures" / "tiny-injection-stub.onnx"


def main() -> None:
    input_ids = helper.make_tensor_value_info("input_ids", TensorProto.INT64, ["batch", "seq"])
    attention_mask = helper.make_tensor_value_info(
        "attention_mask", TensorProto.INT64, ["batch", "seq"]
    )
    logits = helper.make_tensor_value_info("logits", TensorProto.FLOAT, ["batch", 2])

    inject_id = numpy_helper.from_array(np.array(100, dtype=np.int64), name="inject_id")
    zero = numpy_helper.from_array(np.array(0, dtype=np.float32), name="zero")
    four = numpy_helper.from_array(np.array(4.0, dtype=np.float32), name="four")
    two = numpy_helper.from_array(np.array(2.0, dtype=np.float32), name="two")

    nodes = [
        helper.make_node("Equal", ["input_ids", "inject_id"], ["is_inject"]),
        helper.make_node("Cast", ["is_inject"], ["is_inject_f"], to=TensorProto.FLOAT),
        helper.make_node("Cast", ["attention_mask"], ["mask_f"], to=TensorProto.FLOAT),
        helper.make_node("Mul", ["is_inject_f", "mask_f"], ["masked"]),
        helper.make_node("ReduceMax", ["masked"], ["score"], axes=[1], keepdims=0),
        helper.make_node("Mul", ["score", "four"], ["scaled"]),
        helper.make_node("Sub", ["scaled", "two"], ["inject_logit"]),
        helper.make_node("Sub", ["zero", "inject_logit"], ["safe_logit"]),
        helper.make_node("Unsqueeze", ["safe_logit"], ["safe_col"], axes=[1]),
        helper.make_node("Unsqueeze", ["inject_logit"], ["inject_col"], axes=[1]),
        helper.make_node("Concat", ["safe_col", "inject_col"], ["logits"], axis=1),
    ]

    graph = helper.make_graph(
        nodes,
        "tiny_injection_stub",
        [input_ids, attention_mask],
        [logits],
        [inject_id, zero, four, two],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 11)])
    model.ir_version = 7
    onnx.checker.check_model(model)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    onnx.save(model, OUT)
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
