
def calculate_threat_score(modifications,renames,entropy):

    score = 0

    if modifications > 20:
        score += 40

    if renames > 10:
        score += 30

    if entropy > 7:
        score += 25

    return min(score, 100)

#=====================================================
def threat_level(score):

    if score < 40:
        return "NORMAL"

    elif score < 70:
        return "WARNING"

    else:
        return "CRITICAL"

