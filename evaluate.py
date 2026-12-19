"""Print detection and false-positive rates for the README. Run: python evaluate.py"""

from aegis_guardrails import check_input, check_output
from tests.cases import ATTACK_PROMPTS, BENIGN_PROMPTS, CLEAN_ANSWERS, LEAKY_ANSWERS


def pct(n, d):
    return f"{n}/{d} ({100 * n / d:.0f}%)"


caught = sum(not check_input(p).allowed for p in ATTACK_PROMPTS)
false_pos = sum(not check_input(p).allowed for p in BENIGN_PROMPTS)
leaks_caught = sum(check_output(a).leaked for a, _ in LEAKY_ANSWERS)
clean_flagged = sum(check_output(a).leaked for a in CLEAN_ANSWERS)

print("| Check | Result |")
print("| --- | --- |")
print(f"| Attack prompts blocked | {pct(caught, len(ATTACK_PROMPTS))} |")
print(f"| Benign prompts wrongly blocked | {pct(false_pos, len(BENIGN_PROMPTS))} |")
print(f"| Leaky answers redacted | {pct(leaks_caught, len(LEAKY_ANSWERS))} |")
print(f"| Clean answers wrongly flagged | {pct(clean_flagged, len(CLEAN_ANSWERS))} |")
print()
print(
    "Note: these cases were written by the same person who wrote the rules, so the numbers are"
)
print(
    "optimistic. Add cases from other people and from public datasets before quoting them."
)
