
def calculate_threat_score(modifications,renames,entropy):

    score = 0
# testing perpose
    if modifications > 2:
        score += 40

    if renames > 1:
        score += 30

    if entropy > 3:
        score += 25

    return min(score, 100)

#=====================================================
def threat_level(score):

    if score < 40:
        return "NORMAL"

    # elif score < 70:
    #     return "WARNING"

    else:
        return "CRITICAL"

