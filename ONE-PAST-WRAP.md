# One unit past the last safe amount makes the 64-bit fee negative

`calcFeeVulnerable64` multiplies in a 64-bit width, then divides by `10000`. `calcFeeFixed128` multiplies in the wide width first.

At `5000` bps:

| Amount | 64-bit fee | Wide fee |
| --- | --- | --- |
| `1844674407370955` | `922337203685477` | `922337203685477` |
| `1844674407370956` | `-922337203685477` | `922337203685478` |

The two functions agree on the first row. One unit later the narrow fee is negative and the wide fee is still positive. A negative fee is not a discount the user paid for. It is the wrap.

A note has the other edge. Length `256` is allowed and the fixed path charges `128 + 256 = 384`. Length `257` is refused. The cap is inclusive.

This file does not deploy the vulnerable contract.
