from typing import Callable, Optional
import paho.mqtt.client as mqtt
from common.console import debug_yellow

class MqttEndpoint:
    def __init__(self,
                 client_id: str,
                 host: str,
                 port: int,
                 user: str,
                 password: str,
                 keepalive: int,
                 topic_in: str,
                 topic_out: str,
                 qos: int,
                 on_payload: Callable[[bytes], None],
                 on_connected: Optional[Callable[[], None]] = None,
                 debug: bool = True) -> None:
        self.topic_in = topic_in
        self.topic_out = topic_out
        self.qos = qos
        self.on_payload = on_payload
        self.on_connected = on_connected
        self.debug = debug

        try:
            self.client = mqtt.Client(client_id=client_id, protocol=mqtt.MQTTv311)
        except TypeError:
            self.client = mqtt.Client(client_id=client_id)

        self.client.username_pw_set(user, password)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message

        self.host = host
        self.port = port
        self.keepalive = keepalive

    def _on_connect(self, client, userdata, flags, rc, *args, **kwargs):
        if self.debug:
            debug_yellow(f"MQTT connect rc={rc} host={self.host}:{self.port}")
            debug_yellow(f"Subscribing {self.topic_in} (qos={self.qos})")
        client.subscribe(self.topic_in, qos=self.qos)
        if rc == 0 and self.on_connected:
            self.on_connected()

    def _on_message(self, client, userdata, msg):
        if self.debug:
            debug_yellow(f"RX topic={msg.topic} bytes={len(msg.payload)}")
        self.on_payload(msg.payload)

    def start(self) -> None:
        if self.debug:
            debug_yellow("MQTT connecting...")
        self.client.connect(self.host, self.port, self.keepalive)
        self.client.loop_start()

    def stop(self) -> None:
        self.client.loop_stop()
        self.client.disconnect()

    def publish(self, payload: bytes, retain: bool = False) -> None:
        if self.debug:
            debug_yellow(f"TX topic={self.topic_out} bytes={len(payload)} retain={retain}")
        self.client.publish(self.topic_out, payload, qos=self.qos, retain=retain)
