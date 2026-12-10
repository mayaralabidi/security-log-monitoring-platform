"""Isolation Forest helpers. Events are read only through features.parse (whitelist)."""
from sklearn.ensemble import IsolationForest

from . import features as F


def load_events(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            e = F.parse(line)
            if e is not None:
                out.append(e)
    return out


def fit(X, seed=0):
    return IsolationForest(n_estimators=200, random_state=seed).fit(X)


def score(model, X):
    """Higher = more anomalous."""
    return -model.score_samples(X)
