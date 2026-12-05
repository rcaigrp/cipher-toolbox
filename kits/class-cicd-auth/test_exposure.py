import importlib.util, json, pathlib
spec = importlib.util.spec_from_file_location("ce", pathlib.Path(__file__).parent/"check_exposure.py")
ce = importlib.util.module_from_spec(spec); spec.loader.exec_module(ce)

def test_listen_parses():
    out = ce.listen()
    assert isinstance(out, list) and all("ip" in x and "port" in x for x in out)

def test_pub_ifaces():
    assert isinstance(ce.pub_ifaces(), list)

def test_rule_loads():
    import yaml
    rule = yaml.safe_load(open(pathlib.Path(__file__).parent/"detections/admin-plane-auth-probe.yml"))
    assert rule["detection"]["condition"].startswith("selection_admin_path")

if __name__ == "__main__":
    test_listen_parses(); test_pub_ifaces(); test_rule_loads()
    print("all tests pass")
