#!/usr/bin/env python3
"""Generate a Q-SQD block using Qiskit AerSimulator with depolarizing noise."""
import json
import numpy as np
from qiskit_aer import AerSimulator
from qiskit_aer.noise import NoiseModel, depolarizing_error
from qiskit.primitives import BackendEstimatorV2
from qiskit.quantum_info import SparsePauliOp
from qiskit.circuit.library import EfficientSU2

noise_model = NoiseModel()
noise_model.add_all_qubit_quantum_error(depolarizing_error(0.001, 1), ["u1", "u2", "u3"])
noise_model.add_all_qubit_quantum_error(depolarizing_error(0.01, 2), ["cx"])

backend = AerSimulator(noise_model=noise_model)
circuit = EfficientSU2(3, reps=1).decompose()
params = np.zeros(circuit.num_parameters)
observables = [SparsePauliOp("ZZI"), SparsePauliOp("IZZ"), SparsePauliOp("XXX")]

estimator = BackendEstimatorV2(backend=backend)
job = estimator.run([(circuit, observables, params)], precision=0.005)
result = job.result()[0]

evs = result.data.evs
stds = result.data.stds

B = 50
LAMBDA_GUARD = 2.0
unstable_array = []

for k in range(len(evs)):
    x_k = B * float(evs[k])
    r_k = x_k - float(np.floor(x_k))
    d_k = abs(r_k - 0.5) / B
    se_k = float(stds[k])
    if d_k < LAMBDA_GUARD * se_k:
        unstable_array.append(k)

q_sqd_block = {
    "b": B,
    "lambda_scaled": 20000,
    "unstable_array": unstable_array,
    "tpm_quote": "mock_tpm_quote_live_sim",
}
print(json.dumps(q_sqd_block, indent=2))
