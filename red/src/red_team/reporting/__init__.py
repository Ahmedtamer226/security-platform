"""M04-04 export to API-03 (ADR-004). Red-internal.

* ``sarif``          - SARIF 2.1.0 builder for one verified finding (D3, D6)
* ``finding_builder`` - verified PocReplay / chain -> Finding v1.0 (STRIDE, chain_steps)
* ``export_guard``   - last check before a Finding leaves Red (D6, D7, Q3, queue order)

The API-03 client and its on-disk retry queue are a later step (ADR-004 step 8).
"""
