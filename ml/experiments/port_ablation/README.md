# Does the destination port explain the false alarms?

Removing `l4_dst_port`, retraining and selecting a new threshold (0.060 to 0.092) yielded 41 fewer false alarms on UNSW and 18 fewer on CSE. The new forest still flagged **87,907 of 88,048 benign CSE flows**. Keep the released 24-feature model frozen for lab evaluation. Neither candidate meets the external 1% false-positive target.

[Full report and model card](Report.pdf) · [All six comparisons](Comparison.csv) · [Recorded metrics and input digests](ablation.json)

| Test set | RF inputs | False positives | Missed attacks | FPR | Recall |
|---|---:|---:|---:|---:|---:|
| UNSW | 24 | 1,626 | 1 | 0.4723% | 99.9930% |
| UNSW | 23 | 1,585 | 1 | 0.4604% | 99.9930% |
| CSE | 24 | 87,925 | 2,902 | 99.8603% | 75.7195% |
| CSE | 23 | 87,907 | 2,901 | 99.8399% | 75.7279% |

## Method and limits

The December 31 run reused the [transfer study](../cse_transfer/README.md) splits, training-only rate caps and CSE sample. We refit 200 trees with the same seed, leaf size and class weighting. We selected a new threshold of 0.09197854157990677 on UNSW validation under the same 1% false-positive constraint. The original threshold stays unchanged. The observed difference includes threshold selection and retraining. A single seed cannot establish causality.

Report pages 1–3 cover the model and comparison. Pages 4–7 include simulated dashboard examples from [#74](https://github.com/vnvsvv/nexus/pull/74), pending lab measurements and rehearsal notes. The accompanying script replaces the workstation paths mentioned on page 3 with command-line inputs. No live detection rate is claimed.

## Reproduce from the repository root

Follow the transfer study setup with Python 3.11 and its pinned packages. Use its prepared UNSW cache and the CSE sample generated in its output directory. Choose a new output filename.

```sh
python ml/experiments/port_ablation/ablation.py /data/nf-lite-cache-ids-rf-001 /results/ids-xgb-001/cse-sample.parquet /results/port-run.json
python -m pytest -q ml/tests/test_port_ablation.py
```

Check the input digests before comparing the confusion counts. Serialization may differ across environments. Parallel scoring can slightly change floating-point values. The tests check the recorded metrics and comparison table offline. The script writes metrics only and never saves a replacement model.
