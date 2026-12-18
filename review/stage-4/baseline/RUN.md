# Inspector baseline (stage-4 "A starting policy", brief D-95)

    docker build -t exposure-baseline-4 review/stage-4/baseline && docker run -d --name exposure-baseline-4 -p 127.0.0.1:18090:18090 -e PORT=18090 exposure-baseline-4

Built from the specification text and brief D-95 (D-72 with accepted exposures left off the list) only,
extending the inspector's stage-3 baseline. Not implemented (the simulator does not use them): the
stage-1, stage-2 and stage-3 imports with their floors. `dashboard.html` is only a reference page.
