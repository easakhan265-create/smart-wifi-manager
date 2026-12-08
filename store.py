"""Where data is saved. Currently: a local file. Later Firebase: set STORE=firebase.

Only these things are saved here: users, log, schedules, manual_blocked, names.
The router password never goes here (to the cloud); it stays encrypted on the laptop only.
"""
import json
import os
import threading


class JsonStore:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        self.d = json.load(open(path)) if os.path.exists(path) else {}

    def get(self, k, default=None):
        with self.lock:
            return json.loads(json.dumps(self.d.get(k, default)))

    def set(self, k, v):
        with self.lock:
            self.d[k] = v
            tmp = self.path + ".tmp"
            json.dump(self.d, open(tmp, "w"))
            os.replace(tmp, self.path)


class FirebaseStore:
    """Firestore: collection 'router_panel', each key is a document {v: ...}.
    Before running: pip install firebase-admin, and put the path of the service-account key file
    in FIREBASE_KEY (default: firebase-key.json)."""

    def __init__(self):
        import firebase_admin
        from firebase_admin import credentials, firestore
        if not firebase_admin._apps:
            firebase_admin.initialize_app(credentials.Certificate(os.environ.get("FIREBASE_KEY", "firebase-key.json")))
        self.col = firestore.client().collection("router_panel")
        self.cache, self.lock = {}, threading.Lock()

    def get(self, k, default=None):
        with self.lock:
            if k not in self.cache:
                doc = self.col.document(k).get()
                self.cache[k] = doc.to_dict()["v"] if doc.exists else default
            return json.loads(json.dumps(self.cache[k]))

    def set(self, k, v):
        with self.lock:
            self.cache[k] = v
            self.col.document(k).set({"v": v})


def get_store(base):
    if os.environ.get("STORE") == "firebase":
        return FirebaseStore()
    return JsonStore(os.path.join(base, "data", "store.json"))
