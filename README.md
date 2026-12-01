# Zero 27

UDS SecurityAccess (service 0x27) with zero shared secrets.

Status: draft v0.1. Not reviewed. Not tested on hardware. Do not ship it.

## The problem

Service 0x27 often runs on a secret algorithm or one key shared by a whole fleet.
One leaked tester tool or one dumped ECU then opens every vehicle.

Service 0x29 fixes this, but many small and legacy ECUs and testers only speak 0x27.

## The idea

- Zero secrets in the tester.
- Zero shared fleet key. Every ECU holds its own key.
- Zero public-key math. One hash function, SHA-256, does all the work.

The ECU sends a random seed. The backend answers with an HMAC. The ECU checks it.

Details are in [SPEC.md](SPEC.md). Known attacks and controls are in [THREATS.md](THREATS.md).

## What it does not do

- It does not make an ECU compliant with UN R155, UN R156 or the CRA.
- It does not encrypt diagnostic traffic.
- It does not protect the backend. If the master key leaks, the fleet falls.
- It is not unbreakable. It is as strong as SHA-256, the key storage and the implementation.

## Reference module

C11, no dependencies. ECU side and the backend calculations are in `src/`.

```
make test            # build and run the unit tests
make test-sanitize   # same, with address and undefined-behaviour sanitizers
```

The tests run on a PC with a fake clock, fake memory and a fake random source.
They do not prove anything about real hardware, fault injection or side channels.
The module keeps `K_ecu` in plain memory. A production ECU keeps it in the HSM.

## Roadmap

1. Spec review by people who break things for a living.
2. Reference module in C, with unit tests on a PC. First version is in `src/` and `tests/`.
3. Attack test suite that runs the cases in THREATS.md against any 0x27 implementation.
4. Tests on real hardware.

## Prior work

The building blocks are not new. I package them.

- ISO 14229-1:2020 defines service 0x29 Authentication, including a challenge-response mode without PKI.
- SAE paper 2022-01-0132, "UDS Security Access for Constrained ECUs".
- Simma Software, "UDS Security Access (0x27) vs. Authentication (0x29)", describes an HMAC-SHA256 key calculation for 0x27.
- [mkinfe/uds-iso-tp-server](https://github.com/mkinfe/uds-iso-tp-server), a UDS server in C with HMAC-SHA256 security access.
- Van den Herrewegen and Garcia, University of Birmingham, on broken seed-key ciphers in real ECUs.
- "AlgoBuster", Black Hat Asia 2026, on attacks against service 0x27.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Leon Kalema, Stockholm
