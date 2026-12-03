# quantum-advisories

**Security advisories for the quantum software stack, in one command.**

Quantum SDKs (Qiskit, Cirq, PennyLane, Braket, pyQuil, pytket, Stim, QuTiP and 26 more) ship CVEs like any other software. `quantum-advisories` queries the public [OSV.dev](https://osv.dev) database for the quantum packages in your environment, merges duplicate GHSA and PYSEC records, and tells you the version that fixes each one.

```bash
pip install git+https://github.com/devsoniclk/quantum-advisories
quantum-advisories --installed
quantum-advisories --requirements requirements.txt --fail-on high
quantum-advisories --package qiskit==1.2.0 --format json
```

Use `--fail-on` in CI to block a merge on critical or high findings. Data comes from OSV; this tool adds the quantum package list, version matching and de-duplication. MIT licensed, no dependencies.
