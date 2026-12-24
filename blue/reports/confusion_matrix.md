# Blue detector evaluation (blue-rf-1.0, threshold 0.5)

Test windows: 2048 (90 malicious, 1958 benign).

| Detector | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|---|---|---|---|
| rules | 60 | 1948 | 10 | 30 | 0.857 | 0.667 | 0.750 | 0.9805 |
| ml | 86 | 1957 | 1 | 4 | 0.989 | 0.956 | 0.972 | 0.9976 |
| hybrid | 90 | 1947 | 11 | 0 | 0.891 | 1.000 | 0.942 | 0.9946 |

## Threshold sweep (ML alone vs hybrid)

| Threshold | ML FP | ML FN | ML recall | Hybrid FP | Hybrid FN | Hybrid F1 |
|---|---|---|---|---|---|---|
| 0.1 | 1114 | 0 | 1.000 | 1114 | 0 | 0.139 |
| 0.2 | 740 | 0 | 1.000 | 745 | 0 | 0.195 |
| 0.3 | 56 | 2 | 0.978 | 65 | 0 | 0.735 |
| 0.4 | 21 | 2 | 0.978 | 30 | 0 | 0.857 |
| 0.5 | 1 | 4 | 0.956 | 11 | 0 | 0.942 |
| 0.6 | 0 | 17 | 0.811 | 10 | 0 | 0.947 |
| 0.7 | 0 | 20 | 0.778 | 10 | 1 | 0.942 |
| 0.8 | 0 | 47 | 0.478 | 10 | 14 | 0.864 |
| 0.9 | 0 | 60 | 0.333 | 10 | 20 | 0.824 |

## Recall per attack and variant

| Attack | Windows | Rules | ML | Hybrid |
|---|---|---|---|---|
| A1/variant0 | 5 | 1.0 | 1.0 | 1.0 |
| A1/variant1 | 5 | 1.0 | 0.6 | 1.0 |
| A2/variant0 | 5 | 1.0 | 1.0 | 1.0 |
| A2/variant1 | 5 | 1.0 | 0.6 | 1.0 |
| A3/variant0 | 10 | 1.0 | 1.0 | 1.0 |
| A3/variant1 | 10 | 1.0 | 1.0 | 1.0 |
| A4/variant0 | 10 | 0.0 | 1.0 | 1.0 |
| A4/variant1 | 10 | 0.0 | 1.0 | 1.0 |
| A5/variant0 | 5 | 1.0 | 1.0 | 1.0 |
| A5/variant1 | 5 | 1.0 | 1.0 | 1.0 |
| A6/variant0 | 10 | 0.5 | 1.0 | 1.0 |
| A6/variant1 | 10 | 0.5 | 1.0 | 1.0 |
