# Accuracy

Measured on 2026-12-23 with `ctfx evaluate`. Labels are read only when results are compared.

## Real challenges: 28 from the authorised platform

The organisers assigned the categories. "Linux / Networking" was counted as `network`.

| Run | Correct | Accuracy | Right category among all suggestions | Macro F1 | Calibration error | Undecided |
|---|---|---|---|---|---|---|
| **Blind baseline**, files only | 9/28 | 32% | 39% | 0.21 | 0.25 | 17 |
| **Blind baseline**, files and text | 15/28 | 54% | 64% | 0.37 | 0.19 | 3 |
| After changes, files only | 13/28 | 46% | 54% | 0.31 | 0.16 | 7 |
| After changes, files and text | 18/28 | 64% | 71% | 0.57 | 0.13 | 1 |

Always answering "crypto" would score 39%.

**Only the baseline is a fair estimate.** The rules were improved after looking at these same
challenges, so the later rows are optimistic. A new, unseen set is needed to know the real gain.
With 28 cases, one challenge is worth 3.6 points, and single categories have as few as two.

### By category, files and text

| Category | Cases | Baseline precision / recall | After: precision / recall | After: F1 |
|---|---|---|---|---|
| crypto | 11 | 0.83 / 0.91 | 0.79 / 1.00 | 0.88 |
| forensics | 5 | 0.50 / 0.40 | 0.67 / 0.40 | 0.50 |
| misc | 5 | 0.33 / 0.20 | 0.00 / 0.00 | 0.00 |
| network | 2 | 0.00 / 0.00 | 0.33 / 0.50 | 0.40 |
| osint | 2 | - / 0.00 | 1.00 / 0.50 | 0.67 |
| web | 3 | 0.67 / 0.67 | 1.00 / 1.00 | 1.00 |

### Remaining mistakes

- expected forensics, got network: 2
- expected forensics, got steganography: 1
- expected misc, got crypto: 3
- expected misc, got reverse: 1
- expected misc, got steganography: 1
- expected network, got forensics: 1
- expected osint, got misc: 1

Several are differences in naming: the organisers file packet captures under forensics and login
logs under networking, and CTFX does the opposite. These were not "fixed", because that would only
fit this one event. CTFX has no good way to recognise `misc`.

### Is the score a probability?

| Score | Cases | Mean score | Actually right |
|---|---|---|---|
| 0.0 to 0.3 | 1 | 0.00 | 0% |
| 0.3 to 0.5 | 6 | 0.46 | 50% |
| 0.5 to 0.7 | 8 | 0.56 | 75% |
| 0.7 to 0.9 | 8 | 0.76 | 75% |
| 0.9 to 1.0 | 5 | 0.94 | 60% |

No. In the highest group the score is clearly too confident.

### Flags

9 of 28 challenges produced a flag candidate. The true flags were not looked up and nothing was
submitted, so **no flag accuracy is claimed for real challenges**.

## Synthetic cases: 16

`python tests/benchmark.py FOLDER` makes them. Their author also wrote the rules, so high scores are
expected and say nothing about unseen challenges.

| Measure | Result |
|---|---|
| Category | 15/16 |
| Flags found / wrong / missed | 9 / 0 / 0 |
| Expected tools that were run | 25/25, 0 unexpected |
| Tool steps succeeded / failed | 26 / 0 |
| Same result when repeated | yes |

## False positives on ordinary files

16,117 text files from `/usr/share/doc`, `/etc` and program libraries: 0 were called shifted prose
and 10 were called encoded, mostly certificates and hashes. The first version of the shifted-prose
rule failed this check badly and was replaced. The encoding rule was made stricter afterwards.
