import os
import json
import pytest
import subprocess

def run_camp_cli(args):
    """Helper to run the CAMP CLI via subprocess."""
    result = subprocess.run(
        ["camp"] + args,
        capture_output=True,
        text=True
    )
    return result

def test_cli_version():
    result = run_camp_cli(["version"])
    assert result.returncode == 0
    assert "CAMP version" in result.stdout

def test_cli_validate_success(tmp_workspace, sample_media_file, base_access_map):
    map_file = os.path.join(tmp_workspace, "map.json")
    with open(map_file, "w") as f:
        json.dump(base_access_map, f)
        
    result = run_camp_cli(["validate", "--map", map_file])
    assert result.returncode == 0
    assert "perfectly valid" in result.stderr

def test_cli_validate_failure(tmp_workspace, base_access_map):
    # Setup bad map
    del base_access_map["version"]
    map_file = os.path.join(tmp_workspace, "map_bad.json")
    with open(map_file, "w") as f:
        json.dump(base_access_map, f)
        
    result = run_camp_cli(["validate", "--map", map_file])
    assert result.returncode != 0
    assert "Missing required key: 'version'" in result.stderr

def test_cli_encode_decode(tmp_workspace, sample_media_file, base_access_map):
    # Setup files
    map_file = os.path.join(tmp_workspace, "map.json")
    with open(map_file, "w") as f:
        json.dump(base_access_map, f)
        
    in_file = os.path.join(tmp_workspace, "input.txt")
    with open(in_file, "wb") as f:
        f.write(b"Hello secret CLI data!")
        
    art_file = os.path.join(tmp_workspace, "secret.art")
    out_file = os.path.join(tmp_workspace, "output.txt")
    
    # Encode
    res_enc = run_camp_cli(["encode", "--map", map_file, "--in", in_file, "--artifact", art_file])
    assert res_enc.returncode == 0
    assert os.path.exists(art_file)
    
    # Inspect
    res_ins = run_camp_cli(["inspect", "--artifact", art_file])
    assert res_ins.returncode == 0
    assert "Artifact Inspection" in res_ins.stdout
    assert "Valid CRC: Yes" in res_ins.stdout
    
    # Decode
    res_dec = run_camp_cli(["decode", "--map", map_file, "--artifact", art_file, "--out", out_file])
    assert res_dec.returncode == 0
    assert os.path.exists(out_file)
    
    with open(out_file, "rb") as f:
        assert f.read() == b"Hello secret CLI data!"
