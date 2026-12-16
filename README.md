# tool-bpf

eBPF-based data collection tool for the [crucible](https://github.com/perftool-incubator/crucible) performance testing framework.

Collects kernel-level metrics using [bpftrace](https://github.com/bpftrace/bpftrace) scripts and compiled [libbpf CO-RE](https://github.com/libbpf/libbpf) programs. Runs as a passive profiler alongside benchmarks and emits results in the [CommonDataModel](https://github.com/perftool-incubator/CommonDataModel) format.

## CommonDataModel dependency

The post-processor emits the `disallowed-aggregations` metric descriptor field
for TCP round-trip time. Deployments must use a CommonDataModel version that
supports this field; support was added by [CommonDataModel PR #210](https://github.com/perftool-incubator/CommonDataModel/pull/210).
Older strict metric descriptor mappings may reject the field during ingestion.

## Requirements

- Kernel with `CONFIG_DEBUG_INFO_BTF=y` (provides `/sys/kernel/btf/vmlinux`)
- bpftrace >= 0.20 (for `nsecs(realtime)`)
- Fedora 43+ or equivalent with `bpftrace`, `libbpf`, `libbpf-devel`, `bpftool`, `clang` available via dnf
- tracefs mounted in the profiler engine's mount namespace (`bpftools-start` mounts it if absent; bpftrace reads kernel function info from it — required even for BTF/fentry probes)

## Subtools

Subtools are selected with `--subtools <comma-separated-list>` passed to `bpftools-start`. Each subtool is an independent bpftrace script or eBPF program with its own post-processing pipeline.

| Subtool | Source | Metrics |
|---------|--------|---------|
| `tcp-window` | `tcp:tcp_probe` tracepoint | `snd-cwnd`, `ssthresh`, `snd-wnd`, `srtt`, `rcv-wnd` per TCP flow |
| `tx-burst` | `net:net_dev_queue` tracepoint | per-packet enqueue timestamps/lengths |
| `rx-dim` | `fentry:mlx5e_rx_dim_work` | DIM profile steps (timestamps, profile ix, mode, tune state) |

### tcp-window

Captures TCP congestion control and flow-control state per connection using the `tcp:tcp_probe` tracepoint, which fires on every segment received by `tcp_rcv_established()`.

IP addresses are read from the sock struct via BTF (`args->skaddr`) rather than from the `saddr`/`daddr` byte arrays in the tracepoint, which carry `sockaddr_in6` layout (family+port prefix) rather than a raw IP address.

**CDM metrics** (breakouts: `src`, `sport`, `dst`, `dport`):

| Metric | Class | Description |
|--------|-------|-------------|
| `snd-cwnd` | throughput | Congestion window (MSS units) |
| `ssthresh` | throughput | Slow-start threshold (MSS units; 2147483647 = no limit) |
| `snd-wnd` | throughput | Receiver-advertised window (bytes) |
| `srtt` | latency | Smoothed RTT (microseconds) |
| `rcv-wnd` | throughput | Local receive window (bytes) |

`sport`/`dport` reflect the socket's local/remote ports respectively (local = bound port, remote = peer port).

## Usage in a run file

```json
"tool-params": [
    {
        "tool": "bpf",
        "params": [
            { "arg": "subtools", "val": "tcp-window" }
        ]
    }
]
```

Multiple subtools:

```json
{ "arg": "subtools", "val": "tcp-window,tx-burst" }
```

### rx-dim

Records every `mlx5e_rx_dim_work()` invocation — the mlx5e receive-queue Dynamic Interrupt Moderation work function. Each invocation is one DIM profile step; an early burst of steps followed by silence means DIM walked to its profile and parked there. Reads `struct dim` directly from kernel BTF (requires `CONFIG_DEBUG_INFO_BTF=y` and mlx5_core).

Output format (one line per step; the post-processor bins events into 1-second CDM samples — parse with `bpftrace-boot-epoch-ms.txt` to get wall-clock times):

```
nsecs cpu profile_ix mode tune_state steps_right steps_left tired
```

`profile_ix` indexes the device's CQ-moderation profile table (mlx5e: ix0=2µs/256, ix1=8µs/128, ix2=16µs/64, ix3=32µs/64, ix4=64µs/64).

CDM-indexed (binned into 1-second samples, breakout `cpu`):

| Metric | Class | Aggregation | Meaning |
|--------|-------|-------------|---------|
| `profile-ix` | count | avg | DIM profile index in the bin (mlx5e table above) |
| `steps-right` | count | sum | profile steps toward more coalescing in the bin |
| `steps-left` | count | sum | profile steps toward less coalescing in the bin |
| `tired` | boolean | max | 1 if DIM gave up stepping due to oscillation in the bin |

`steps_right`/`steps_left` are cumulative per DIM instance, so the post-processor emits per-bin deltas (tracked per CPU; assumes one DIM instance per CPU, i.e. one pinned rx queue per interrupt — true for the pinned benchmark topology). `profile-ix`/`tired` are correct regardless of that assumption.

## Adding a new subtool

1. Add a bpftrace script `subtools/<name>.bt` that writes space-separated fields to stdout with a `#`-prefixed header line.
2. Add a `case` block in `bpftools-start` to launch it.
3. Add a `files-from-controller` entry in `rickshaw.json` for the `.bt` file.
4. Implement `process_<name>()` in `bpftools-post-process.py` and register it in `SUBTOOL_HANDLERS`.
