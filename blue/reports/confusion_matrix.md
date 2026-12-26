# Blue detector evaluation (blue-rf-1.2, threshold 0.45)

Test windows: 2048 (100 malicious, 1948 benign).

| Detector | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|---|---|---|---|
| rules | 60 | 1938 | 10 | 40 | 0.857 | 0.600 | 0.706 | 0.9756 |
| ml | 100 | 1936 | 12 | 0 | 0.893 | 1.000 | 0.943 | 0.9941 |
| hybrid | 100 | 1927 | 21 | 0 | 0.826 | 1.000 | 0.905 | 0.9897 |

## Threshold sweep (ML alone vs hybrid)

| Threshold | ML FP | ML FN | ML recall | Hybrid FP | Hybrid FN | Hybrid F1 |
|---|---|---|---|---|---|---|
| 0.1 | 201 | 0 | 1.000 | 206 | 0 | 0.493 |
| 0.2 | 143 | 0 | 1.000 | 148 | 0 | 0.575 |
| 0.3 | 89 | 0 | 1.000 | 95 | 0 | 0.678 |
| 0.4 | 31 | 0 | 1.000 | 38 | 0 | 0.840 |
| 0.5 | 6 | 0 | 1.000 | 15 | 0 | 0.930 |
| 0.6 | 1 | 1 | 0.990 | 11 | 0 | 0.948 |
| 0.7 | 0 | 5 | 0.950 | 10 | 1 | 0.947 |
| 0.8 | 0 | 7 | 0.930 | 10 | 2 | 0.942 |
| 0.9 | 0 | 25 | 0.750 | 10 | 16 | 0.866 |

## Recall per attack and variant

| Attack | Windows | Rules | ML | Hybrid |
|---|---|---|---|---|
| A1/variant0 | 5 | 1.0 | 1.0 | 1.0 |
| A1/variant1 | 5 | 1.0 | 1.0 | 1.0 |
| A2/variant0 | 5 | 1.0 | 1.0 | 1.0 |
| A2/variant1 | 5 | 1.0 | 1.0 | 1.0 |
| A3/variant0 | 10 | 1.0 | 1.0 | 1.0 |
| A3/variant1 | 10 | 1.0 | 1.0 | 1.0 |
| A4/variant0 | 10 | 0.0 | 1.0 | 1.0 |
| A4/variant1 | 10 | 0.0 | 1.0 | 1.0 |
| A5/variant0 | 5 | 1.0 | 1.0 | 1.0 |
| A5/variant1 | 5 | 1.0 | 1.0 | 1.0 |
| A6/variant0 | 10 | 0.5 | 1.0 | 1.0 |
| A6/variant1 | 10 | 0.5 | 1.0 | 1.0 |
| A7/variant0 | 5 | 0.0 | 1.0 | 1.0 |
| A7/variant1 | 5 | 0.0 | 1.0 | 1.0 |
