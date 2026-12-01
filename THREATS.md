# Zero 27 threats

First pass. Engineering judgment, no target ECU behind it.
This is not a TARA. A TARA needs a real item: MCU, HSM, bootloader, network and backend.

| # | Threat | Control in the spec | What stays open |
| --- | --- | --- | --- |
| 1 | Weak or predictable seed. Old answers get replayed. | 16-byte seed from a hardware random source, single use. | Quality of the random source on the target chip. |
| 2 | Reset between requestSeed and sendKey to skip the check. | Reset leaves the ECU locked. Seed expires on reset. | Bootloader and application must both obey. |
| 3 | Failed-attempt counter wiped by a power cycle. | Counter in non-volatile memory, incremented before the compare. | Flash wear and power-loss handling. |
| 4 | Fault injection on the compare step. | Constant-time compare, checked twice. | Double checks slow an attacker. They don't stop a good lab. |
| 5 | `K_ecu` read out through debug or memory dump. | Key in protected storage, debug locked. | Loss of one ECU key opens that ECU only. |
| 6 | `K_master` stolen from the backend. | Key and all derivations inside an HSM. | The whole fleet falls. No ECU-side control helps. |
| 7 | Stolen or misused tester account. | Per-tester identity in the MAC, revocation, logging. | Answers issued before revocation stay valid for their seed. |
| 8 | Guessing the response. | Full 32-byte MAC, attempt limit and delay. | None known at this length. |
| 9 | Man in the middle after a legitimate unlock. | None in v0.1. | The session after unlock is not protected. |
| 10 | SHA-256 is broken. | None. | Everything falls at once. |

## Sources for the attack list

- Threats 1 to 4 follow the attack classes in "AlgoBuster", Black Hat Asia 2026.
- Threat 5 follows the firmware extraction work by Van den Herrewegen and Garcia, University of Birmingham.
- Threats 6 to 10 are my own additions.

## Not covered at all

- Side channels on the HMAC computation.
- Supply chain attacks on key injection at the plant.
- Attacks on the backend application around the HSM.
