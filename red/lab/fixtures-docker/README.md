# Docker fixture set (standalone mode inside the compose stack)

`fixtures/` targets the host-run lab (`localhost:8099`). Inside the `red` container,
`localhost` is the container itself, so the Red image reads this set instead
(`RED_FIXTURES_DIR`). The targets are the lab hostnames of the Shared Technical Standards
(s.8), which resolve to the lab proxy on the internal `lab` network:

| asset | target | through |
|---|---|---|
| `...0011` | `http://flask-lab.lab:5000` | lab-proxy -> lab-flask |
| `...0012` | `http://juice-shop.lab:3000` | lab-proxy -> lab-juiceshop |

Same shape and validation as API-01 (`grc/assets.json`), same exercise id. The HAR under
`inputs/` is the synthetic login capture from `fixtures/`, with only the host changed.
