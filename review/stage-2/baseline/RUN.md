# Inspector baseline (stage-2 "A starting policy")

    docker build -t exposure-baseline-2 review/stage-2/baseline && docker run -d --name exposure-baseline-2 -p 127.0.0.1:18090:18090 -e PORT=18090 exposure-baseline-2

Built from the specification text only. Not implemented (the simulator does not use them): the
stage-1 import and the dashboard.
