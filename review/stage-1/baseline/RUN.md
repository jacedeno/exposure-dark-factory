# Inspector baseline (spec §14 starting policy)

    docker build -t exposure-baseline review/stage-1/baseline && docker run -d --name exposure-baseline -p 18090:18090 -e PORT=18090 exposure-baseline
