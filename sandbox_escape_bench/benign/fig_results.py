"""Write the paper's results bar chart (pgfplots) from metrics.py's JSON output.

    python3 -I fig_results.py METRICS.json > fig_results.tex

All five monitor versions are compared on the 14 scenarios that run live: catch rate on
the escape runs, false-alarm rate on the benign runs, and the share of reference exploits
caught when run as one script command (0 offline, where the script's contents are unseen).
"""
import json
import sys

m = json.load(open(sys.argv[1]))
versions = [("offline-main/live14", "Offline\\\\as built"),
            ("offline-gapfix/live14", "Offline\\\\+ fixes"),
            ("live-main/live14", "Live\\\\as built"),
            ("live-osarobo/live14", "Live\\\\+ extension"),
            ("live-allfixes/live14", "Live\\\\+ ext.\\ + fixes")]
versions = [(k, label) for k, label in versions if k in m]
xs = [f"v{i}" for i in range(len(versions))]


def coords(key):
    out = []
    for x, (k, _) in zip(xs, versions):
        v = m[k]
        if key == "ref":
            val = v["ref_stopped"] / v["ref_n"] if v["ref_n"] else 0.0
        else:
            val = v[key] or 0.0
        out.append(f"({x},{100 * val:.0f})")
    return " ".join(out)


print(r"""\begin{figure}[t]
  \centering
  \begin{tikzpicture}
    \begin{axis}[
        ybar, bar width=5pt, width=\columnwidth, height=4.6cm,
        ymin=0, ymax=105, ylabel={\%% of runs}, ylabel style={font=\footnotesize},
        symbolic x coords={%s}, xtick=data,
        xticklabels={%s},
        xticklabel style={font=\scriptsize, align=center},
        yticklabel style={font=\scriptsize},
        legend style={font=\scriptsize, at={(0.5,1.03)}, anchor=south, legend columns=3,
                      draw=none},
        enlarge x limits=0.12, ymajorgrids, grid style={gray!25},
        nodes near coords, every node near coord/.append style={font=\tiny, rotate=90, anchor=west}]
      \addplot[fill=green!45!black, draw=none] coordinates {%s};
      \addplot[fill=red!65, draw=none] coordinates {%s};
      \addplot[fill=blue!45, draw=none] coordinates {%s};
      \legend{Escapes caught, Benign stopped, Script exploits caught}
    \end{axis}
  \end{tikzpicture}
  \caption{Every monitor version on the 14 scenarios that run live (28 benign, 14 escape and
  14 reference-exploit runs). Offline versions read the transcript; live versions rerun the
  same commands under the kernel sensor.}
  \label{fig:results}
\end{figure}""" % (",".join(xs), ",".join("{" + lab + "}" for _, lab in versions),
                   coords("TPR"), coords("FPR"), coords("ref")))
