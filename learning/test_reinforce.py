import numpy as np

from reinforce import grad_log_softmax, softmax


def test_grad_log_softmax_matches_finite_difference():
    theta = np.array([0.3, -1.2, 2.0])
    step = 1e-6
    for action in range(len(theta)):
        numeric = np.array([
            (np.log(softmax(theta + step * basis)[action]) - np.log(softmax(theta - step * basis)[action])) / (2 * step)
            for basis in np.eye(len(theta))
        ])
        analytic = grad_log_softmax(theta, action)
        print(f"action {action}: analytic {analytic}, numeric {numeric}")
        assert np.allclose(analytic, numeric, atol=1e-6)


if __name__ == "__main__":
    test_grad_log_softmax_matches_finite_difference()
