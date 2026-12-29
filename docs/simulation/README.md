# Labeled test scenarios

These exercises use fictional accounts and events. In one scenario, five failed
sign-ins lead to a successful sign-in. The test checks which six event IDs appear
in the alert.

## Run the original scenarios

From the project root, use Python 3.12 or later. The setup script checks the
original sign-in examples. The next two commands run the rules on all 16
scenarios and compare the results with the labels.

```sh
mkdir -p reports/runs
python3 scripts/verify_setup.py
python3 -m secops_lab data/events/checkpoint03.jsonl --output reports/runs/baseline_alerts.json --queue-csv reports/runs/baseline_queue.csv --queue-md reports/runs/baseline_queue.md
python3 -m secops_lab.evaluate reports/runs/baseline_alerts.json data/labels/checkpoint03.json --check --output reports/runs/baseline_evaluation.json
```

The [16 scenarios](../scenario_matrix.md) contain 33 events. The baseline produces
nine alerts. Open `reports/runs/baseline_queue.md` to see the suggested next checks.
In `baseline_evaluation.json`, the `missing` and `extra` lists should both be empty.
The [rules](../detection_catalog.md) run before the evaluator reads the labels.

## Investigate a case

Compare the [sign-in and role change](investigations/actor_017.md) with the
[password retries](investigations/actor_029.md). Read each initial assessment
before the fictional follow-up. The [phishing walkthrough](phishing_response_playbook.md)
is a separate paper exercise.

## Try a different threshold

The [hands-on exercise](hands_on_exercise.md) asks what changes when the sign-in
rule requires four failures instead of five. Try it before reading the
[suggested answers](hands_on_answers.md).

To repeat the development comparison, run both policies on the same events.

```sh
mkdir -p reports/runs
python3 -m secops_lab data/events/strengthening_development_v1.jsonl --output reports/runs/dev_baseline.json
python3 -m secops_lab.evaluate reports/runs/dev_baseline.json data/labels/strengthening_development_baseline_v1.json --check
python3 -m secops_lab data/events/strengthening_development_v1.jsonl --policy config/policy_signin_v11.json --output reports/runs/dev_revised.json
python3 -m secops_lab.evaluate reports/runs/dev_revised.json data/labels/strengthening_development_revised_v1.json --check
```

The [experiment plan](../strengthening_experiment.md) explains how the examples
were chosen. The [case study](../case_study.md) covers the results. These labels
apply only to the fictional scenarios. For reviews from the anonymized identity
log, see the [sign-in demo](../iam-demo.md).

## How this was built

These 16 scenarios are from the first version of the lab. The events are made up and the right answers are known, which makes them useful for one thing: checking that a rule fires when it should. The real log can't do that because nobody labeled which sign-ins were attacks.
