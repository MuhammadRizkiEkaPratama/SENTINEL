"""Compare a host audit with an earlier audit (the baseline) and list what changed."""


def warnings(audit):
    return {(result["id"], result["message"]) for result in audit["results"]
            if result["level"] == "WARNING"}


def detail_lines(audit):
    """Listed items such as SUID files and open ports, as (check ID, line) pairs."""
    return {(result["id"], line) for result in audit["results"] for line in result["details"]}


def compare_audits(baseline, current):
    """Return one line per change, or an empty list when nothing changed."""
    changes = []
    old_index = baseline["summary"]["hardening_index"]
    new_index = current["summary"]["hardening_index"]
    if old_index != new_index:
        changes.append(f"Hardening index: {old_index} -> {new_index}")
    changes += [f"New WARNING {check}: {message}"
                for check, message in sorted(warnings(current) - warnings(baseline))]
    changes += [f"Fixed WARNING {check}: {message}"
                for check, message in sorted(warnings(baseline) - warnings(current))]
    changes += [f"New in {check}: {line}"
                for check, line in sorted(detail_lines(current) - detail_lines(baseline))]
    changes += [f"Gone from {check}: {line}"
                for check, line in sorted(detail_lines(baseline) - detail_lines(current))]
    return changes
