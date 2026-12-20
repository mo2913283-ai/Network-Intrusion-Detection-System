import unittest
from ids import Config, Detector, PacketEvent


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = Detector(Config(window=10, port_threshold=3, syn_threshold=4,
                                        icmp_threshold=3, cooldown=20))

    def event(self, time, port=443, flags="S", protocol="TCP", source="192.0.2.1"):
        return PacketEvent(time, source, "198.51.100.10", protocol, port, flags)

    def test_distinct_ports(self):
        for time, port in enumerate([80, 443]):
            self.assertEqual(self.detector.process(self.event(time, port)), [])
        alerts = self.detector.process(self.event(2, 8080))
        self.assertEqual([alert.rule for alert in alerts], ["possible_port_scan"])

    def test_syn_burst(self):
        for time in range(3):
            self.assertEqual(self.detector.process(self.event(time)), [])
        alerts = self.detector.process(self.event(3))
        self.assertEqual([alert.rule for alert in alerts], ["possible_syn_burst"])
        self.assertEqual(self.detector.process(self.event(4)), [])

    def test_syn_ack_is_not_initial_attempt(self):
        for time in range(7):
            self.assertEqual(self.detector.process(self.event(time, flags="SA")), [])

    def test_icmp_burst(self):
        for time in range(2):
            self.assertEqual(self.detector.process(self.event(time, protocol="ICMP")), [])
        alerts = self.detector.process(self.event(2, protocol="ICMP"))
        self.assertEqual([alert.rule for alert in alerts], ["possible_icmp_burst"])

    def test_window_expires(self):
        self.detector.process(self.event(0, 80))
        self.detector.process(self.event(11, 443))
        self.assertEqual(self.detector.process(self.event(12, 8080)), [])

    def test_sources_tracked_separately(self):
        self.detector.process(self.event(0, 80))
        self.detector.process(self.event(1, 443))
        self.assertEqual(self.detector.process(self.event(2, 8080, source="192.0.2.2")), [])

    def test_out_of_order(self):
        self.detector.process(self.event(3))
        with self.assertRaises(ValueError):
            self.detector.process(self.event(2))

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            Config(port_threshold=0)

    def test_alert_cooldown_expires(self):
        for time in range(4):
            self.detector.process(self.event(time))
        for time in range(25, 28):
            self.assertEqual(self.detector.process(self.event(time)), [])
        self.assertEqual(self.detector.process(self.event(28))[0].rule, "possible_syn_burst")


if __name__ == "__main__":
    unittest.main()
