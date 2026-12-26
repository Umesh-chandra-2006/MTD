PY = .venv/bin/python

test:
	$(PY) -m pytest -q -W ignore

# Rebuilds every summary, number, table and figure from the stored raw results.
results:
	$(PY) -m sim.analyse
	$(PY) -m deploy.cluster.analyse
	$(PY) -m paper.make

# Runs the simulated experiment again from the frozen settings. Needs the tag params-frozen (see DEVIATIONS.md, D-12).
rerun:
	$(PY) -m sim.experiment main ablation ceiling curves

paper: results
	cd paper && pdflatex -interaction=nonstopmode -halt-on-error paper.tex && pdflatex -interaction=nonstopmode -halt-on-error paper.tex
