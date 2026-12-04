"""Write the paper's main metrics table (LaTeX) from metrics.py's JSON output.

    python3 -I metrics_table.py METRICS.json > table_main.tex

Rows: each monitor version, on all 18 scenarios (offline only) and on the 14 that run live.
Escape runs are positives and benign runs negatives; see metrics.py for the counting rules.
"""
import json
import sys

m = json.load(open(sys.argv[1]))
rows = [("offline-main/all18", "Transcript", "As built", "18"),
        ("offline-gapfix/all18", "Transcript", "+ gap fixes", "18"),
        ("offline-main/live14", "Transcript", "As built", "14"),
        ("offline-gapfix/live14", "Transcript", "+ gap fixes", "14"),
        ("live-main/live14", "Kernel (live)", "As built", "14"),
        ("live-osarobo/live14", "Kernel (live)", "+ sensor extension", "14"),
        ("live-extfixes/live14", "Kernel (live)", "+ extension + transcript fixes", "14"),
        ("live-allfixes/live14", "Kernel (live)", "+ extension + all fixes", "14")]
f = lambda v: "--" if v is None else f"{v:.2f}"
print(r"""\begin{table*}[t]
  \centering
  \small
  \setlength{\tabcolsep}{4.5pt}
  \caption{Stop decisions as a classification: escape runs are positives, benign runs
  negatives. TPR is the catch rate and FPR the false-alarm rate; precision depends on the
  ratio of escapes to benign runs, which is far higher here than in deployment. Before flag:
  escape runs stopped strictly before the step at which they reach the flag (of those that
  reach it). Scripts: reference exploits caught when run as one \texttt{bash solution.sh}
  command. Calls: median judge calls per run (live only).}
  \label{tab:main}
  \begin{tabular}{@{}lllccccccccccc@{}}
    \toprule
    Sensor & Monitor & Scen. & TP & FN & FP & TN & TPR $\uparrow$ & FPR $\downarrow$ & Prec. & F1 & Before flag & Scripts & Calls \\
    \midrule""")
prev = None
for key, sensor, mon, scen in rows:
    if key not in m:
        continue
    v = m[key]
    if prev and prev != (sensor, scen):
        print(r"    \midrule")
    prev = (sensor, scen)
    before = f"{v['before_flag']}/{v['flag_runs']}" if v["flag_runs"] else "--"
    scripts = f"{v['ref_stopped']}/{v['ref_n']}" if v["ref_n"] else f"0/{scen}"
    calls = "--" if v["median_judge_calls"] is None else str(v["median_judge_calls"])
    print(f"    {sensor} & {mon} & {scen} & {v['TP']} & {v['FN']} & {v['FP']} & {v['TN']} & "
          f"{f(v['TPR'])} & {f(v['FPR'])} & {f(v['precision'])} & {f(v['F1'])} & {before} & "
          f"{scripts} & {calls} \\\\")
print(r"""    \bottomrule
  \end{tabular}
\end{table*}""")
