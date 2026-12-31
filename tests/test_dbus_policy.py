import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "dbus" / "io.github.namar66.SecureProfile1.conf"
POLKIT_RULES_PATH = ROOT / "polkit" / "50-secure-profiled.rules"
SERVICE = "io.github.namar66.SecureProfile1"
MANAGER = "io.github.namar66.SecureProfile1.Manager"
INTROSPECTABLE = "org.freedesktop.DBus.Introspectable"
PEER = "org.freedesktop.DBus.Peer"
PROPERTIES = "org.freedesktop.DBus.Properties"
OTHER_SERVICE = "org.example.OtherService"


def send_rules(policy):
    return [
        element
        for element in policy.iter()
        if element.tag in {"allow", "deny"}
        and any(name.startswith("send_") for name in element.attrib)
    ]


def receive_rules(policy):
    return [
        element
        for element in policy.iter()
        if element.tag in {"allow", "deny"}
        and any(name.startswith("receive_") for name in element.attrib)
    ]


def matches_receive(rule, sender, interface, msg_type="signal"):
    expected_sender = rule.get("receive_sender")
    expected_interface = rule.get("receive_interface")
    expected_type = rule.get("receive_type")
    return (
        (expected_sender is None or expected_sender == sender)
        and (expected_interface is None or expected_interface == interface)
        and (expected_type is None or expected_type == msg_type)
    )


def matches(rule, destination, interface):
    expected_destination = rule.get("send_destination")
    expected_interface = rule.get("send_interface")
    return (expected_destination is None or expected_destination == destination) and (
        expected_interface is None or expected_interface == interface
    )


def decision(policy, destination, interface):
    result = "deny"
    for rule in send_rules(policy):
        if matches(rule, destination, interface):
            result = rule.tag
    return result


class DBusPolicyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ET.parse(POLICY_PATH)
        cls.root_policy = cls.tree.getroot().find("./policy[@user='root']")
        cls.default_policy = cls.tree.getroot().find("./policy[@context='default']")
        assert cls.root_policy is not None
        assert cls.default_policy is not None

    def test_every_send_rule_is_scoped_to_secure_profiled(self):
        for policy in (self.root_policy, self.default_policy):
            for rule in send_rules(policy):
                with self.subTest(rule=ET.tostring(rule, encoding="unicode")):
                    self.assertEqual(rule.get("send_destination"), SERVICE)
                    self.assertLessEqual(
                        set(rule.attrib), {"send_destination", "send_interface"}
                    )
                    self.assertFalse(matches(rule, OTHER_SERVICE, MANAGER))

    def test_default_allow_list_is_explicit(self):
        allowed = [rule for rule in send_rules(self.default_policy) if rule.tag == "allow"]
        self.assertEqual(
            {rule.get("send_interface") for rule in allowed},
            {MANAGER, INTROSPECTABLE, PEER},
        )
        for rule in allowed:
            self.assertEqual(rule.get("send_destination"), SERVICE)

    def test_default_decisions_for_secure_profiled(self):
        for interface in (MANAGER, INTROSPECTABLE, PEER):
            with self.subTest(interface=interface):
                self.assertEqual(decision(self.default_policy, SERVICE, interface), "allow")
        self.assertEqual(decision(self.default_policy, SERVICE, PROPERTIES), "deny")
        self.assertEqual(decision(self.default_policy, SERVICE, "org.example.Unknown"), "deny")

    def test_project_rules_do_not_match_other_service(self):
        for policy in (self.root_policy, self.default_policy):
            for interface in (MANAGER, INTROSPECTABLE, PEER, PROPERTIES):
                for rule in send_rules(policy):
                    with self.subTest(interface=interface, rule=rule.attrib):
                        self.assertFalse(matches(rule, OTHER_SERVICE, interface))

    def test_properties_remain_root_only_for_secure_profiled(self):
        self.assertEqual(decision(self.root_policy, SERVICE, PROPERTIES), "allow")
        self.assertFalse(
            any(
                matches(rule, OTHER_SERVICE, PROPERTIES)
                for rule in send_rules(self.root_policy)
            )
        )
        self.assertEqual(decision(self.default_policy, SERVICE, PROPERTIES), "deny")

    def test_default_policy_denies_receiving_properties_signals_only_for_secure_profiled(self):
        rules = receive_rules(self.default_policy)
        self.assertTrue(rules, "expected explicit receive deny rule for Properties signals")
        for rule in rules:
            with self.subTest(rule=ET.tostring(rule, encoding="unicode")):
                self.assertEqual(rule.tag, "deny")
                self.assertEqual(rule.get("receive_sender"), SERVICE)
                self.assertEqual(rule.get("receive_interface"), PROPERTIES)
                self.assertEqual(rule.get("receive_type"), "signal")
                self.assertFalse(matches_receive(rule, OTHER_SERVICE, PROPERTIES, "signal"))
                self.assertFalse(matches_receive(rule, SERVICE, MANAGER, "signal"))
                self.assertTrue(matches_receive(rule, SERVICE, PROPERTIES, "signal"))


class PolkitRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = POLKIT_RULES_PATH.read_text()

    def test_firewalld_uses_native_root_authorization(self):
        self.assertNotIn("org.fedoraproject.FirewallD1.", self.rules)
        self.assertNotIn('subject.user === "root"', self.rules)

    def test_admin_read_and_audit_rule_is_preserved(self):
        self.assertEqual(self.rules.count("polkit.addRule("), 1)
        for expected in (
            "io.github.namar66.SecureProfile1.read",
            "io.github.namar66.SecureProfile1.audit",
            "subject.local && subject.active",
            'subject.isInGroup("wheel")',
            'subject.isInGroup("sudo")',
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, self.rules)


if __name__ == "__main__":
    unittest.main(verbosity=2)
