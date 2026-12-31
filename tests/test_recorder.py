import numpy as np

from meta_emg.recorder import load, loss


def test_older_npz_recordings_load(tmp_path):
    np.savez(tmp_path / "r.npz", emg=np.zeros((32, 8), np.uint16), batch_sequence=[10, 12], batch_t_us=[78125, 93750],
             batch_host_s=[0.0, 0.1], meta='{"hand": "right"}')
    saved = load(tmp_path / "r.npz")
    assert saved.emg.shape == (32, 8) and saved.meta["hand"] == "right" and saved.loss.missing == 1


def test_loss_of_empty_recording():
    assert loss(np.array([], np.int64), np.array([], np.int64)).expected == 0


def test_loss_across_the_sequence_wrap():
    result = loss(np.array([65533, 65535, 0, 2]), np.array([0, 15625, 23437, 39062]))
    assert (result.expected, result.missing) == (6, 2)


def test_loss_when_the_sensors_start_again():
    # As recorded from the band: 4 s without data, then the sequence starts low again.
    result = loss(np.array([96, 97, 24, 25]), np.array([0, 7812, 4_026_886, 4_034_698]))
    assert result.missing == 513
