import hashlib
import os
import mlflow


def data_hash(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:16]


def log_run(name, params, metrics, data_path=None, model=None, tracking_uri=None):
    mlflow.set_tracking_uri(tracking_uri or os.getenv("MLFLOW_TRACKING_URI", "sqlite:///mlflow.db")) 
    mlflow.set_experiment("storyline")
    with mlflow.start_run(run_name=name):
        mlflow.log_params({"seed": 42, **params})
        if data_path:
            mlflow.log_param("data_sha256", data_hash(data_path))
        mlflow.log_metrics({k: float(v) for k, v in metrics.items()})
        if model is not None:
            import os
            import tempfile

            import joblib
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, f"{name}.joblib")
                joblib.dump(model, p)
                mlflow.log_artifact(p, "model")
