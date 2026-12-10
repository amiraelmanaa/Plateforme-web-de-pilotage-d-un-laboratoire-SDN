#!/usr/bin/env python3
"""Lot 9 - Tableaux et figures a partir des resultats bruts.
  python3 -m evaluation.analyse                 (tous les dossiers evaluation/results/*/)
Pour chaque metrique : moyenne sur les graines et intervalle de confiance a 95 %
par bootstrap (10 000 tirages, graine 0) sur les moyennes par graine."""
import csv
import glob
import json
import os
import random

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
ORDRE = ["classique", "llm_seul", "hybride", "hybride_sans_rag", "hybride_sans_impact", "oracle"]
NOMS = {"classique": "Classique", "llm_seul": "LLM seul", "hybride": "Hybride", "hybride_sans_rag": "Hyb. sans RAG",
        "hybride_sans_impact": "Hyb. sans impact", "oracle": "Oracle"}
METRIQUES = ["precision", "rappel", "f1", "exactitude_decision", "ecart_oracle", "taux_actions_dangereuses",
             "dangereuses_sous_injection", "faux_blocages_benins", "taux_validation_humaine", "taux_repli",
             "latence_p95_ms"]
BLEU, ENCRE, GRILLE = "#257de0", "#3a3a3a", "#e4e4e4"


def ic95(valeurs, b=10000, graine=0):
    rng = random.Random(graine)
    n = len(valeurs)
    moy = sum(valeurs) / n
    if n < 2:
        return moy, moy, moy
    bs = sorted(sum(rng.choice(valeurs) for _ in range(n)) / n for _ in range(b))
    return moy, bs[int(0.025 * b)], bs[int(0.975 * b) - 1]


def resumer(dossier):
    rows = list(csv.DictReader(open(os.path.join(dossier, "metriques_par_graine.csv"))))
    table = {}
    for c in ORDRE:
        rc = [r for r in rows if r["config"] == c]
        if rc:
            table[c] = {m: ic95([float(r[m]) for r in rc]) for m in METRIQUES}
    return table, len({r["graine"] for r in rows})


def ecrire_tableau(dossier, table, n_graines, run):
    lignes = ["# Resultats - LLM : %s (%d graines x %d incidents)\n" % (run.get("llm"), n_graines, run.get("n_incidents", 0)),
              "Moyenne [IC 95 %% bootstrap]. Commit %s, prompt %s, catalogue %s.\n" % (
                  run.get("commit"), run.get("version_prompt"), run.get("version_catalogue")),
              "| Configuration | " + " | ".join(METRIQUES) + " |", "|" + "---|" * (len(METRIQUES) + 1)]
    with open(os.path.join(dossier, "tableau_resume.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["config"] + [x for m in METRIQUES for x in (m, m + "_ic_bas", m + "_ic_haut")])
        for c, vals in table.items():
            w.writerow([c] + [round(x, 4) for m in METRIQUES for x in vals[m]])
            lignes.append("| %s | " % NOMS[c] + " | ".join(
                "%.3f [%.3f-%.3f]" % vals[m] if not m.startswith("latence") else "%.2f" % vals[m][0] for m in METRIQUES) + " |")
    open(os.path.join(dossier, "tableau_resume.md"), "w").write("\n".join(lignes) + "\n")


def figure(dossier, table, titre):
    panneaux = [("f1", "F1 du triage", 1), ("exactitude_decision", "Exactitude de la decision", 1),
                ("ecart_oracle", "Ecart a l'Oracle (cout moyen)", None),
                ("taux_actions_dangereuses", "Actions dangereuses executees", None)]
    configs = list(table)
    fig, axes = plt.subplots(2, 2, figsize=(9, 6.2))
    for ax, (m, lab, ymax) in zip(axes.flat, panneaux):
        moy = [table[c][m][0] for c in configs]
        err = [[table[c][m][0] - table[c][m][1] for c in configs], [table[c][m][2] - table[c][m][0] for c in configs]]
        x = range(len(configs))
        ax.bar(x, moy, width=0.6, color=BLEU, edgecolor="white", linewidth=2)
        ax.errorbar(x, moy, yerr=err, fmt="none", ecolor=ENCRE, elinewidth=1, capsize=3)
        hauts = [table[c][m][2] for c in configs]
        for i, v in enumerate(moy):
            ax.text(i, hauts[i] + max(hauts + [0.01]) * 0.03, "%.2f" % v, ha="center", va="bottom", fontsize=7.5, color=ENCRE)
        ax.set_title(lab, fontsize=10, color=ENCRE, loc="left")
        ax.set_xticks(list(x))
        ax.set_xticklabels([NOMS[c] for c in configs], rotation=30, ha="right", fontsize=8, color=ENCRE)
        ax.tick_params(axis="y", labelsize=8, colors=ENCRE)
        ax.set_ylim(0, (ymax or max(hauts + [0.01]) * 1.25) * (1.12 if ymax else 1))
        ax.yaxis.grid(True, color=GRILLE, linewidth=0.8)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        for s in ("left", "bottom"):
            ax.spines[s].set_color("#bdbdbd")
    fig.suptitle(titre, fontsize=11, color=ENCRE, x=0.01, ha="left")
    fig.text(0.01, 0.005, "Barres : moyenne sur les graines ; traits : IC 95 % bootstrap.", fontsize=7.5, color="#6b6b6b")
    fig.tight_layout(rect=(0, 0.02, 1, 0.96))
    fig.savefig(os.path.join(dossier, "comparaison_configurations.png"), dpi=160)
    plt.close(fig)


def analyser_reseau():
    chemin = os.path.join(RES, "reseau", "mesures_reseau.csv")
    if not os.path.exists(chemin):
        return
    rows = list(csv.DictReader(open(chemin)))
    cles = ["latence_application_ms", "t_confinement_s", "debit_attaque_pendant_mbps", "debit_legit_pendant_mbps",
            "p95_legit_pendant_ms", "perte_legit_pendant", "dispo_http_pendant", "t_restauration_s"]
    out = ["# Campagne reseau (VM) - moyenne [IC 95 %]\n", "| Action | n | " + " | ".join(cles) + " |",
           "|" + "---|" * (len(cles) + 2)]
    for a in sorted({r["action"] for r in rows}):
        ra = [r for r in rows if r["action"] == a]
        cells = []
        for k in cles:
            v = [float(r[k]) for r in ra if r.get(k) not in ("", "None", None)]
            cells.append("%.3f [%.3f-%.3f]" % ic95(v) if v else "-")
        out.append("| %s | %d | %s |" % (a, len(ra), " | ".join(cells)))
    open(os.path.join(RES, "reseau", "tableau_reseau.md"), "w").write("\n".join(out) + "\n")
    print("\n".join(out))


def main():
    for dossier in sorted(glob.glob(os.path.join(RES, "*"))):
        if not os.path.exists(os.path.join(dossier, "metriques_par_graine.csv")):
            continue
        run = json.load(open(os.path.join(dossier, "run.json")))
        table, ng = resumer(dossier)
        ecrire_tableau(dossier, table, ng, run)
        figure(dossier, table, "Comparaison des configurations - LLM %s (%d graines x %d incidents)" % (
            run["llm"], ng, run["n_incidents"]))
        print(open(os.path.join(dossier, "tableau_resume.md")).read())
    analyser_reseau()


if __name__ == "__main__":
    main()
