# Inspector baseline (stage-3 "A starting policy", brief D-72)

    docker build -t exposure-baseline-3 review/stage-3/baseline && docker run -d --name exposure-baseline-3 -p 127.0.0.1:18090:18090 -e PORT=18090 exposure-baseline-3

Built from the specification text and brief D-72 only, extending the inspector's stage-2 baseline.
Not implemented (the simulator does not use them): the stage-1 and stage-2 imports and the dashboard.
