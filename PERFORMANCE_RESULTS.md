## Performance Run

## Environment

- Node.js: v20.15.0
- Platform: darwin arm64
- CPU cores: 8
- Host memory (GB): 24.00

## Benchmark Configuration

- Warmup lines: 10,000
- Timed lines: 120,000
- Sampling rate: 1 per 10 lines

## Results

- Total elapsed (ms): 276.4062
- Throughput (lines/sec): 434,144
- Throughput (lines/min): 26,048,623
- Redacted output ratio: 83.33%
- Sampled avg latency (ms): 0.0014
- Sampled p50 latency (ms): 0.0011
- Sampled p95 latency (ms): 0.0019
- Sampled p99 latency (ms): 0.0035

## Notes

- Workload mixes structured JSON and invalid JSON fallback paths.
- Results are single-process, single-thread benchmark values.
- Use this script as a baseline and compare against future changes.


---

## Performance Run

Generated: 2026-04-17T18:18:31.031Z

## Environment

- Node.js: v20.15.0
- Platform: darwin arm64
- CPU cores: 8
- Host memory (GB): 24.00

## Benchmark Configuration

- Warmup lines: 10,000
- Timed lines: 120,000
- Sampling rate: 1 per 10 lines

## Results

- Total elapsed (ms): 272.3857
- Throughput (lines/sec): 440,552
- Throughput (lines/min): 26,433,109
- Redacted output ratio: 83.33%
- Sampled avg latency (ms): 0.0017
- Sampled p50 latency (ms): 0.0010
- Sampled p95 latency (ms): 0.0025
- Sampled p99 latency (ms): 0.0040

## Notes

- Workload mixes structured JSON and invalid JSON fallback paths.
- Results are single-process, single-thread benchmark values.
- Use this script as a baseline and compare against future changes.


---

## Performance Run — baseline vs custom patterns

Generated: 2026-04-17T18:20:11.061Z

## Environment

- Node.js: v20.15.0
- Platform: darwin arm64
- CPU cores: 8
- Host memory (GB): 24.00

## Benchmark Configuration

- Warmup lines: 10,000 (separate warmup per policy)
- Timed lines: 120,000 (same lines for both)
- Sampling rate: 1 per 10 lines
- Custom patterns: 10 (SSN, US phone, IPv4, JWT, AWS key, order ref, UK postcode, IBAN, MAC, date)

## Results

| Metric | Baseline | +10 custom patterns | Δ |
| --- | --- | --- | --- |
| Total elapsed (ms) | 339.3742 | 352.8951 | +4.0% |
| Throughput (lines/sec) | 353,592 | 340,044 | -3.8% |
| Throughput (lines/min) | 21,215,522 | 20,402,662 | -3.8% |
| Redacted ratio | 83.33% | 83.33% | — |
| Avg latency (ms) | 0.0016 | 0.0018 | +13.3% |
| p50 latency (ms) | 0.0010 | 0.0010 | -4.0% |
| p95 latency (ms) | 0.0031 | 0.0039 | +25.3% |
| p99 latency (ms) | 0.0066 | 0.0064 | -3.2% |
| Throughput slowdown | — | — | 1.04× slower |

## Notes

- Workload mixes structured JSON and invalid JSON fallback paths.
- Custom patterns run unconditionally on every scanned text field (no hint gates).
- Results are single-process, single-thread benchmark values.
- Use this script as a baseline and compare against future changes.


---

## Performance Run — extended benchmark matrix

Generated: 2026-04-20T16:26:49.045Z

## Environment

- Node.js: v20.15.0
- Platform: darwin arm64
- CPU cores: 8
- Host memory (GB): 24.00

## Benchmark Configuration

- Warmup lines: 10,000 (separate warmup per policy)
- Timed lines: 120,000 (same lines for all scenarios)
- Sampling rate: 1 per 10 lines
- Custom patterns: 10 (SSN, US phone, IPv4, JWT, AWS key, order ref, UK postcode, IBAN, MAC, date)
- Scenario count: 6

## Results

| Scenario | Total elapsed (ms) | Throughput (lines/sec) | Throughput vs baseline | p95 latency (ms) | p99 latency (ms) |
| --- | --- | --- | --- | --- | --- |
| Baseline | 473.7179 | 253,315 | baseline | 0.0027 | 0.0079 |
| +10 custom patterns | 404.4605 | 296,692 | +17.1% | 0.0031 | 0.0064 |
| Exact-path policy (3 paths) | 297.0348 | 403,993 | +59.5% | 0.0029 | 0.0051 |
| Exact-path policy (10 paths) | 302.2211 | 397,060 | +56.7% | 0.0029 | 0.0058 |
| Exact-path policy (callback censor) | 265.2240 | 452,448 | +78.6% | 0.0027 | 0.0043 |
| Profile wildcard ["*"] | 256.5778 | 467,694 | +84.6% | 0.0024 | 0.0038 |

## Relative Slowdown vs Baseline

| Scenario | Slowdown |
| --- | --- |
| Baseline | 1.00× |
| +10 custom patterns | 0.85× slower |
| Exact-path policy (3 paths) | 0.63× slower |
| Exact-path policy (10 paths) | 0.64× slower |
| Exact-path policy (callback censor) | 0.56× slower |
| Profile wildcard ["*"] | 0.54× slower |

## Notes

- Workload mixes structured JSON and invalid JSON fallback paths.
- Custom patterns run unconditionally on every scanned text field (no hint gates).
- Exact-path scenarios use exact include/exclude checks only (no wildcard/deep-glob matching).
- `complianceProfiles: ["*"]` is compared directly with explicit profile selection.
- Results are single-process, single-thread benchmark values.
- Use this script as a baseline and compare against future changes.


---

## Performance Run — extended benchmark matrix

Generated: 2026-04-20T16:28:05.213Z

## Environment

- Node.js: v20.15.0
- Platform: darwin arm64
- CPU cores: 8
- Host memory (GB): 24.00

## Benchmark Configuration

- Warmup lines: 10,000 (separate warmup per policy)
- Timed lines: 120,000 (same lines for all scenarios)
- Sampling rate: 1 per 10 lines
- Rounds per scenario: 3 (median reported)
- Custom patterns: 10 (SSN, US phone, IPv4, JWT, AWS key, order ref, UK postcode, IBAN, MAC, date)
- Scenario count: 6

## Results

| Scenario | Total elapsed (ms) | Throughput (lines/sec) | Throughput vs baseline | p95 latency (ms) | p99 latency (ms) |
| --- | --- | --- | --- | --- | --- |
| Baseline | 185.9123 | 645,466 | baseline | 0.0019 | 0.0027 |
| +10 custom patterns | 230.1271 | 521,451 | -19.2% | 0.0025 | 0.0035 |
| Exact-path policy (3 paths) | 184.0780 | 651,898 | +1.0% | 0.0019 | 0.0030 |
| Exact-path policy (10 paths) | 276.8126 | 433,506 | -32.8% | 0.0030 | 0.0097 |
| Exact-path policy (callback censor) | 215.4440 | 556,989 | -13.7% | 0.0026 | 0.0034 |
| Profile wildcard ["*"] | 176.0492 | 681,628 | +5.6% | 0.0017 | 0.0026 |

## Relative Slowdown vs Baseline

| Scenario | Slowdown |
| --- | --- |
| Baseline | 1.00× |
| +10 custom patterns | 1.24× slower |
| Exact-path policy (3 paths) | 1.01× faster |
| Exact-path policy (10 paths) | 1.49× slower |
| Exact-path policy (callback censor) | 1.16× slower |
| Profile wildcard ["*"] | 1.06× faster |

## Notes

- Workload mixes structured JSON and invalid JSON fallback paths.
- Custom patterns run unconditionally on every scanned text field (no hint gates).
- Exact-path scenarios use exact include/exclude checks only (no wildcard/deep-glob matching).
- `complianceProfiles: ["*"]` is compared directly with explicit profile selection.
- Results are single-process, single-thread benchmark values.
- Use this script as a baseline and compare against future changes.
