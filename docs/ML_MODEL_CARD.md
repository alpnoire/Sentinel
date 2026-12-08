# Sentinel X Flow Classifier Model Card

## Model
- Model family: CatBoost binary classifier
- Task: classify CICFlowMeter-style network flow records as benign or attack
- Training entry point: `ml/accuracy_pipeline.py`
- Inference entry point: `ml/predict.py`
- Output: attack probability and thresholded `attack` / `benign` label

## Intended use
Research, offline evaluation, and analyst-assisted triage on flow records with features compatible with the CICIDS2017 MachineLearningCSV schema. It is not an autonomous blocking system and must not be used as the sole basis for security decisions.

## Training and evaluation design
The accuracy-first pipeline ingests all labelled rows from the CICIDS2017 MachineLearningCSV flow-feature archive, preserves observed class prevalence, and excludes direct identifiers such as flow ID, source/destination IP, source port, timestamp, and label. It groups records by source CSV and timestamp minute so a minute bucket cannot cross train, validation, and test partitions. Optuna tunes CatBoost against validation average precision. The decision threshold is selected on validation data under a configured false-positive-rate ceiling. The held-out test partition is evaluated after model selection.

## Dataset and limitations
CICIDS2017 is a dated, laboratory-generated benchmark. Its traffic patterns, attack mix, feature generation and class distribution do not represent every real network. Minute-grouped holdout reduces direct temporal overlap but does not prove generalization to independent networks, unseen attack families, encrypted traffic, or zero-day threats. Rare attack classes have too few examples for strong class-specific claims.

The model consumes aggregated flow features. Sentinel X's passive host sensor currently records OS-visible connection metadata, not the complete CICFlowMeter feature vector. A separately validated flow-aggregation component is required before this model can be used on live sensor telemetry.

## Operational safeguards
- Treat the validation-selected threshold as a starting point; recalibrate on representative, independently collected traffic.
- Review false positives and false negatives before operational use.
- Do not automatically block traffic based on this model.
- Keep dataset files and trained model artifacts out of source control. The repository contains reproducible training code and evaluation procedure; obtain datasets from their official source and train locally.
- Verify dataset terms for any use beyond research and cite the dataset's original publication.

## Reproducibility
See the `Accuracy-first ML track` section in the root README for installation, dataset placement, training, and inference commands. Training writes a local `.joblib` model bundle and `.metrics.json` report under `artifacts/`.
