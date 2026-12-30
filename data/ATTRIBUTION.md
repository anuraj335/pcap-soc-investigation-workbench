# Public capture attribution

The file `tcp_syn_lab_attack_sample.pcap` is a shortened excerpt of `TCP-SYN attack 3_17-3_25.pcap` from:

> Sudesh Kumar and Sunanda Gupta (2022), “SDN-TCP-SYN ATTACK-DDOS DATASET”, Mendeley Data, V2, DOI [10.17632/236bd4cjmk.2](https://doi.org/10.17632/236bd4cjmk.2).

The dataset is licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/). The authors describe the attack capture as a TCP SYN-flood exercise generated in a Mininet software-defined networking lab, and separately describe a normal-traffic capture.

This project excerpt contains the first 100,000 packets of the 383,677,336-byte attack PCAP. It was shortened for the hosted demo and was not otherwise modified. The retained packets span approximately 7 minutes 29 seconds of the source capture. The excerpt SHA-256 is `27715ca75af6ac816479da8f3d57a45e7b0fef37ff330e486638165a265f080d` and can be checked with:

```bash
sha256sum data/tcp_syn_lab_attack_sample.pcap
```

This is captured lab traffic, not a live production incident. The app presents packet metadata and heuristic review prompts. It does not establish malicious intent or produce an automatic threat verdict.
