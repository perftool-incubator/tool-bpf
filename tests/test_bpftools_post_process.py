#!/usr/bin/env python3
# -*- mode: python; indent-tabs-mode: nil; python-indent-level: 4 -*-
# vim: autoindent tabstop=4 shiftwidth=4 expandtab softtabstop=4 filetype=python

import importlib.util
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


def load_post_processor():
    toolbox = types.ModuleType("toolbox")
    metrics = types.ModuleType("toolbox.metrics")
    metrics.log_sample = mock.Mock()
    metrics.finish_samples = mock.Mock()
    sys.modules["toolbox"] = toolbox
    sys.modules["toolbox.metrics"] = metrics

    os.environ["TOOLBOX_HOME"] = str(Path(__file__).parents[1])
    path = Path(__file__).parents[1] / "bpftools-post-process.py"
    spec = importlib.util.spec_from_file_location("bpftools_post_process", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, metrics


class DescriptorAggregationTests(unittest.TestCase):
    def test_tcp_window_descriptor_policies(self):
        module, metrics = load_post_processor()
        sample = "1000000000 192.0.2.1 1000 192.0.2.2 2000 10 20 30 40 50\n"

        with tempfile.TemporaryDirectory() as directory:
            previous_directory = os.getcwd()
            os.chdir(directory)
            try:
                Path("bpftrace-boot-epoch-ms.txt").write_text("0\n")
                Path("tcp-window-stdout.txt").write_text(sample)
                module.process_tcp_window("tcp-window-stdout.txt")
            finally:
                os.chdir(previous_directory)

        descriptors = [call.args[1] for call in metrics.log_sample.call_args_list]
        self.assertEqual(len(descriptors), 5)
        self.assertEqual(descriptors[0]["default-aggregation"], "avg")
        srtt = next(desc for desc in descriptors if desc["type"] == "srtt")
        self.assertEqual(srtt["disallowed-aggregations"], ["sum"])
        for desc in descriptors:
            if desc["type"] != "srtt":
                self.assertNotIn("disallowed-aggregations", desc)


if __name__ == "__main__":
    unittest.main()


class RxDimPostProcessTests(unittest.TestCase):
    def test_rx_dim_metrics_and_deltas(self):
        module, metrics = load_post_processor()
        # Two DIM instances would interleave on one CPU in the general case,
        # but the pinned topology has one instance per CPU; events below use a single CPU.
        lines = [
            "# nsecs cpu profile_ix mode tune_state steps_right steps_left tired",
            "1000000000 95 1 0 2 0 0 0",
            "1500000000 95 1 0 2 1 0 0",   # one step right in bin 1
            "2500000000 95 2 0 2 2 0 0",   # one more step right in bin 2
            "3500000000 95 2 0 1 2 0 0",   # no delta (same counter)
        ]
        with tempfile.TemporaryDirectory() as directory:
            previous_directory = os.getcwd()
            os.chdir(directory)
            try:
                Path("bpftrace-boot-epoch-ms.txt").write_text("0\n")
                Path("rx-dim-stdout.txt").write_text("\n".join(lines) + "\n")
                module.process_rx_dim("rx-dim-stdout.txt")
            finally:
                os.chdir(previous_directory)

        calls = metrics.log_sample.call_args_list
        types = [call.args[1]["type"] for call in calls]
        self.assertEqual(types.count("profile-ix"), 3)
        self.assertEqual(types.count("steps-right"), 3)
        # per-bin step deltas: bin 1s = 1 (first in-file event has no predecessor), 2s = 1, 3s = 0
        steps = [call.args[3]["value"] for call in calls if call.args[1]["type"] == "steps-right"]
        self.assertEqual(steps, [1.0, 1.0, 0.0])
        for call in calls:
            self.assertEqual(call.args[2], {"cpu": "95"})
        descs = {call.args[1]["type"]: call.args[1] for call in calls}
        self.assertEqual(descs["profile-ix"]["default-aggregation"], "avg")
        self.assertEqual(descs["steps-right"]["default-aggregation"], "sum")
        self.assertEqual(descs["steps-left"]["default-aggregation"], "sum")
        self.assertEqual(descs["tired"]["class"], "boolean")
        self.assertEqual(descs["tired"]["default-aggregation"], "max")
