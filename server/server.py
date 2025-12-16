import os
import sys
import json
import threading
from cryptography.hazmat.primitives.asymmetric import x25519

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from common.config import load_json
from common.console import msg_green, debug_yellow, err_red
from common.crypto import ensure_x25519_keypair, b64d, b64e, pub_raw
from common.mqtt import MqttEndpoint
from common.ratchet import init_server_state, encrypt_packet, decrypt_packet, ingest_hello, IgnoreMessage


def main() -> None:
    base_dir = os.path.dirname(__file__)
    cfg = load_json(os.path.join(base_dir, "server.json"))

    debug = bool(cfg.get("debug", True))

    uid = cfg["uid"]
    broker = cfg["broker"]
    mqtt_cfg = cfg["mqtt"]
    c = cfg["crypto"]

    def rpath(p: str) -> str:
        return p if os.path.isabs(p) else os.path.join(base_dir, p)

    priv_path = rpath(c["private_key_path"])
    pub_path = rpath(c["public_key_path"])

    rk = b64d(c["root_key_b64"])
    if len(rk) != 16:
        raise ValueError("root_key_b64 debe ser 16 bytes.")

    priv, pub, created = ensure_x25519_keypair(priv_path, pub_path)
    if created and debug:
        debug_yellow("Generadas claves X25519 del server.")

    st = init_server_state(rk, priv, pub)
    aad_ctx = c.get("aad", "svr-chat-v1").encode("utf-8")
    qos = int(mqtt_cfg.get("qos", 0))

    ready_evt = threading.Event()
    peer_uid = "cli"

    def publish_server_key() -> None:
        meta = {"v": 1, "type": "server_key", "uid": uid, "dh": b64e(pub_raw(pub))}
        ep.publish(
            json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            retain=True
        )

    def on_payload(payload: bytes) -> None:
        nonlocal peer_uid

        try:
            obj = json.loads(payload.decode("utf-8"))
            if isinstance(obj, dict):
                t = obj.get("type")

                if t == "hello":
                    peer_uid = obj.get("from", peer_uid)
                    peer_pub = x25519.X25519PublicKey.from_public_bytes(b64d(obj["dh"]))
                    ingest_hello(st, peer_pub)

                    if not ready_evt.is_set():
                        msg_green("[LISTO PARA COMUNICAR]")
                        ready_evt.set()

                        ctrl = {"v": 1, "type": "ready", "from": uid}
                        ep.publish(
                            json.dumps(ctrl, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                            retain=False
                        )
                    return

                if t in ("ready", "server_key"):
                    return
        except Exception:
            pass

        if not ready_evt.is_set():
            return

        try:
            sender, text = decrypt_packet(st, payload, aad_ctx)
            msg_green(f"[RECIBIDO] {sender} -> {uid}: {text}")
        except IgnoreMessage:
            return
        except Exception as e:
            err_red(f"[server] Error decrypt: {e}")

    ep = MqttEndpoint(
        client_id=uid,
        host=broker["host"],
        port=int(broker["port"]),
        user=broker["user"],
        password=broker["pass"],
        keepalive=int(broker["keepalive"]),
        topic_in=mqtt_cfg["topic_in"],
        topic_out=mqtt_cfg["topic_out"],
        qos=qos,
        on_payload=on_payload,
        on_connected=publish_server_key,
        debug=debug
    )

    ep.start()
    if debug:
        debug_yellow("Esperando handshake")

    ready_evt.wait()

    try:
        while True:
            line = input()
            if line.strip() == "/quit":
                break
            if not line.strip():
                continue

            pkt = encrypt_packet(st, uid, line, aad_ctx)
            ep.publish(pkt, retain=False)
            msg_green(f"[ENVIADO] {uid} -> {peer_uid}: {line}")
    finally:
        ep.stop()


if __name__ == "__main__":
    main()
