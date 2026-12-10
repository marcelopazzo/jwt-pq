# Composite ML-DSA test vectors

The JOSE examples of Appendix A of
[draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/07/),
from `examples/jose/examples/*.jose.json` in
[ietf-wg-jose/draft-ietf-jose-pq-composite-sigs](https://github.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs)
at commit `953ec3e` (tag `draft-ietf-jose-pq-composite-sigs-07`).

The only change is that `jwk`, which some upstream files hold as a string
in Python dictionary notation, is stored here as a JSON object. Replace
these files when jwt-pq moves to a new revision of the draft.
