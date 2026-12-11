"""Tests for platform/infra/scripts/check_provider_pins.py (the Terraform provider pin guard).

Builds small Terragrunt/Terraform trees under tmp_path and asserts the guard reports each policy
violation (non-exact root pin, module range without an upper bound or above the root pin, missing lock,
lock version published on or after the cutoff, unofficial zh: hash, missing platform hashes), accepts a
compliant tree, rebuilds the table from lock files through an injected fetcher, and holds the
repository's real tree to the policy.
"""

import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "platform" / "infra" / "scripts" / "check_provider_pins.py"

_spec = importlib.util.spec_from_file_location("check_provider_pins", SCRIPT)
guard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guard)

CUTOFF = "2026-12-05T00:00:00Z"
PIN = "6.75.0"
LATE_PIN = "6.76.0"
ADDRESS = "hashicorp/aws"
PLATFORMS = ["linux_amd64", "linux_arm64", "darwin_arm64", "darwin_amd64"]
MANIFEST_SUM = "a" * 64

# Distinct, syntactically valid SHA-256 hex digests, one per official zip.
PLATFORM_ZIPS = {
    f"terraform-provider-aws_{PIN}_{platform}.zip": f"{index:064x}"
    for index, platform in enumerate(PLATFORMS + ["windows_amd64"], start=1)
}
LATE_ZIPS = {
    f"terraform-provider-aws_{LATE_PIN}_{platform}.zip": f"{index:064x}"
    for index, platform in enumerate(PLATFORMS, start=101)
}
REQUIRED_ZH = [f"zh:{PLATFORM_ZIPS[f'terraform-provider-aws_{PIN}_{p}.zip']}" for p in PLATFORMS]
H1 = [f"h1:platform-{n}=" for n in range(4)]

TABLE = {
    "cutoff": CUTOFF,
    "providers": {
        ADDRESS: {
            PIN: {
                "published_at": "2026-12-03T20:04:31Z",
                "sha256sums_url": "https://example.test/sums",
                "sha256sums": PLATFORM_ZIPS,
            },
            LATE_PIN: {
                "published_at": "2026-12-06T10:00:00Z",
                "sha256sums_url": "https://example.test/sums",
                "sha256sums": LATE_ZIPS,
            },
        }
    },
}

TABLE_NAME = "provider-checksums.json"
INFRA = Path("platform") / "infra"


def root_hcl_text(version=f"= {PIN}", extra=""):
    return (
        'generate "provider" {\n  path = "provider.tf"\n  contents = <<EOF\n'
        "terraform {\n  required_providers {\n    aws = {\n"
        f'      source  = "hashicorp/aws"\n      version = "{version}"\n    }}\n{extra}  }}\n}}\n'
        'provider "aws" {\n  region = "us-east-1"\n}\nEOF\n}\n'
    )


def module_text(version=f">= 5.0, <= {PIN}"):
    return (
        'terraform {\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n'
        f'      version = "{version}"\n    }}\n  }}\n}}\n'
    )


def lock_text(version=PIN, hashes=None):
    rendered = ",\n    ".join(f'"{h}"' for h in (H1 + REQUIRED_ZH if hashes is None else hashes))
    return (
        f'provider "registry.terraform.io/hashicorp/aws" {{\n  version     = "{version}"\n'
        f'  constraints = "{version}"\n  hashes = [\n    {rendered},\n  ]\n}}\n'
    )


@pytest.fixture
def tree(tmp_path):
    """A compliant tree: an exact pin in root.hcl, one bounded module, one Terragrunt unit with a matching lock."""
    infra = tmp_path / INFRA
    (infra / "terragrunt" / "us-east-1" / "repo").mkdir(parents=True)
    (infra / "terraform-modules" / "repo").mkdir(parents=True)
    (tmp_path / INFRA / TABLE_NAME).write_text(json.dumps(TABLE), encoding="utf-8")
    (infra / "terragrunt" / "root.hcl").write_text(root_hcl_text(), encoding="utf-8")
    (infra / "terraform-modules" / "repo" / "main.tf").write_text(module_text(), encoding="utf-8")
    unit = infra / "terragrunt" / "us-east-1" / "repo"
    (unit / "terragrunt.hcl").write_text(
        'include "root" {\n  path = find_in_parent_folders("root.hcl")\n}\n\nterraform {\n  source = "x"\n}\n',
        encoding="utf-8",
    )
    (unit / guard.LOCK_NAME).write_text(lock_text(), encoding="utf-8")
    return tmp_path


def run_check(root):
    return guard.check(root, root / INFRA / TABLE_NAME)


def unit_dir(root):
    return root / INFRA / "terragrunt" / "us-east-1" / "repo"


def module_main(root):
    return root / INFRA / "terraform-modules" / "repo" / "main.tf"


def root_hcl(root):
    return root / INFRA / "terragrunt" / "root.hcl"


class TestCompliantTree:
    def test_exact_root_pin_bounded_module_and_matching_lock_pass(self, tree):
        assert run_check(tree) == []

    def test_comments_do_not_hide_or_invent_providers(self, tree):
        module_main(tree).write_text(
            '# aws = { source = "hashicorp/aws", version = ">= 1" }\n' + module_text() + '/* version = ">= 2" */\n',
            encoding="utf-8",
        )
        assert run_check(tree) == []

    def test_module_bound_below_the_root_pin_passes(self, tree):
        module_main(tree).write_text(module_text(">= 5.0, <= 6.0.0"), encoding="utf-8")
        assert run_check(tree) == []

    def test_module_with_only_an_upper_bound_passes(self, tree):
        module_main(tree).write_text(module_text(f"<= {PIN}"), encoding="utf-8")
        assert run_check(tree) == []


class TestRootPinViolations:
    @pytest.mark.parametrize("constraint", [">= 5.70", "~> 6.0", "6.75.0", f">= 5.0, <= {PIN}", "= 6.75"])
    def test_non_exact_root_constraint_fails(self, tree, constraint):
        root_hcl(tree).write_text(root_hcl_text(constraint), encoding="utf-8")
        violations = run_check(tree)
        assert any("is not an exact '= X.Y.Z' pin" in v and repr(constraint) in v for v in violations)

    def test_root_hcl_without_required_providers_fails(self, tree):
        root_hcl(tree).write_text('provider "aws" {\n  region = "us-east-1"\n}\n', encoding="utf-8")
        assert any("declares no required_providers pin" in v for v in run_check(tree))

    def test_root_provider_without_version_fails(self, tree):
        root_hcl(tree).write_text(
            'terraform {\n  required_providers {\n    aws = {\n      source = "hashicorp/aws"\n    }\n  }\n}\n',
            encoding="utf-8",
        )
        assert any("constraint None is not an exact" in v for v in run_check(tree))

    def test_second_root_provider_with_loose_constraint_fails_even_when_first_is_exact(self, tree):
        extra = '    random = {\n      source  = "hashicorp/random"\n      version = ">= 3.0"\n    }\n'
        root_hcl(tree).write_text(root_hcl_text(extra=extra), encoding="utf-8")
        assert any("hashicorp/random" in v and "not an exact" in v for v in run_check(tree))

    def test_unit_without_any_root_hcl_fails(self, tree):
        root_hcl(tree).unlink()
        assert any("has no root.hcl above it" in v for v in run_check(tree))


class TestModuleViolations:
    def test_module_range_without_upper_bound_fails(self, tree):
        module_main(tree).write_text(module_text(">= 5.0"), encoding="utf-8")
        assert any("has no '<= X.Y.Z' upper bound" in v for v in run_check(tree))

    def test_module_upper_bound_above_the_root_pin_fails(self, tree):
        module_main(tree).write_text(module_text(f">= 5.0, <= {LATE_PIN}"), encoding="utf-8")
        assert any(f"upper bound {LATE_PIN} exceeds the root pin {PIN}" in v for v in run_check(tree))

    def test_module_without_provider_constraint_fails(self, tree):
        module_main(tree).write_text('resource "aws_ecrpublic_repository" "this" {}\n', encoding="utf-8")
        assert any("module declares no provider constraint" in v for v in run_check(tree))

    def test_module_provider_without_a_root_pin_fails(self, tree):
        extra = '    random = {\n      source  = "hashicorp/random"\n      version = "<= 3.0.0"\n    }\n'
        module_main(tree).write_text(module_text().replace("  }\n}\n", extra + "  }\n}\n"), encoding="utf-8")
        assert any("hashicorp/random has no exact pin in any root.hcl" in v for v in run_check(tree))


class TestLockViolations:
    def test_missing_lock_fails(self, tree):
        (unit_dir(tree) / guard.LOCK_NAME).unlink()
        assert run_check(tree) == [f"platform/infra/terragrunt/us-east-1/repo: missing {guard.LOCK_NAME}"]

    def test_terragrunt_directory_without_terraform_source_is_not_a_unit(self, tree):
        sentinel = tree / INFRA / "terragrunt" / "us-east-1" / "sentinel"
        sentinel.mkdir()
        (sentinel / "terragrunt.hcl").write_text("# intentionally empty\n", encoding="utf-8")
        assert run_check(tree) == []

    def test_lock_version_published_after_cutoff_fails(self, tree):
        root_hcl(tree).write_text(root_hcl_text(f"= {LATE_PIN}"), encoding="utf-8")
        module_main(tree).write_text(module_text(f">= 5.0, <= {LATE_PIN}"), encoding="utf-8")
        late_zh = [f"zh:{digest}" for digest in LATE_ZIPS.values()]
        (unit_dir(tree) / guard.LOCK_NAME).write_text(lock_text(LATE_PIN, H1 + late_zh), encoding="utf-8")
        violations = run_check(tree)
        assert any(
            f"lock hashicorp/aws {LATE_PIN} was published 2026-12-06T10:00:00Z, on or after" in v for v in violations
        )

    def test_lock_version_exactly_at_cutoff_fails(self, tree):
        table_path = tree / INFRA / TABLE_NAME
        table = json.loads(table_path.read_text(encoding="utf-8"))
        table["providers"][ADDRESS][PIN]["published_at"] = CUTOFF
        table_path.write_text(json.dumps(table), encoding="utf-8")
        assert any("on or after the cutoff" in v for v in run_check(tree))

    def test_zh_hash_absent_from_official_sums_fails(self, tree):
        forged = f"zh:{'f' * 64}"
        (unit_dir(tree) / guard.LOCK_NAME).write_text(lock_text(hashes=H1 + REQUIRED_ZH + [forged]), encoding="utf-8")
        where = "platform/infra/terragrunt/us-east-1/repo"
        assert run_check(tree) == [f"{where}: lock hashicorp/aws {PIN}: {forged} is not in the official SHA256SUMS"]

    def test_lock_missing_a_required_platform_fails(self, tree):
        (unit_dir(tree) / guard.LOCK_NAME).write_text(lock_text(hashes=H1 + REQUIRED_ZH[:3]), encoding="utf-8")
        assert any("no zh: hash for darwin_amd64" in v for v in run_check(tree))

    def test_lock_with_too_few_h1_hashes_fails(self, tree):
        (unit_dir(tree) / guard.LOCK_NAME).write_text(lock_text(hashes=H1[:2] + REQUIRED_ZH), encoding="utf-8")
        assert any("fewer than 4 h1: hashes" in v for v in run_check(tree))

    def test_lock_version_not_in_table_fails(self, tree):
        (unit_dir(tree) / guard.LOCK_NAME).write_text(lock_text("6.1.0"), encoding="utf-8")
        violations = run_check(tree)
        assert any("lock hashicorp/aws 6.1.0 is not in the checksum table" in v for v in violations)
        assert any("differs from the exact pin 6.75.0" in v for v in violations)

    def test_lock_for_a_provider_the_root_does_not_pin_fails(self, tree):
        (unit_dir(tree) / guard.LOCK_NAME).write_text(
            lock_text() + 'provider "registry.terraform.io/hashicorp/random" {\n  version = "3.0.0"\n}\n',
            encoding="utf-8",
        )
        assert any("lock hashicorp/random 3.0.0 is not pinned in root.hcl" in v for v in run_check(tree))

    def test_lock_without_entry_for_pinned_provider_fails(self, tree):
        (unit_dir(tree) / guard.LOCK_NAME).write_text(
            'provider "registry.terraform.io/hashicorp/random" {\n  version = "3.0.0"\n}\n', encoding="utf-8"
        )
        assert any("lock file has no entry for hashicorp/aws (pinned 6.75.0)" in v for v in run_check(tree))

    def test_terragrunt_cache_directories_are_not_scanned(self, tree):
        cache = unit_dir(tree) / ".terragrunt-cache" / "abc" / "module"
        cache.mkdir(parents=True)
        (cache / "main.tf").write_text(module_text(">= 1"), encoding="utf-8")
        assert run_check(tree) == []


class TestTable:
    def test_missing_table_raises(self, tmp_path):
        with pytest.raises(guard.TableError, match="cannot read checksum table"):
            guard.load_table(tmp_path / "absent.json")

    @pytest.mark.parametrize(
        "body",
        [
            '{"providers": {}}',
            '{"cutoff": "2026-12-05T00:00:00Z"}',
            '{"cutoff": "2026-12-05T00:00:00", "providers": {}}',
            '{"cutoff": "x", "providers": {}}',
        ],
    )
    def test_malformed_table_raises(self, tmp_path, body):
        table = tmp_path / "t.json"
        table.write_text(body, encoding="utf-8")
        with pytest.raises(guard.TableError):
            guard.load_table(table)

    def test_z_suffix_timestamps_parse_with_a_utc_offset(self):
        assert guard.parse_time("2026-12-05T00:00:00Z").utcoffset().total_seconds() == 0


class TestMain:
    def test_main_returns_zero_and_is_quiet_on_a_compliant_tree(self, tree, capsys):
        assert guard.main(["--root", str(tree)]) == 0
        assert capsys.readouterr().err == ""

    def test_main_returns_one_and_names_each_violation(self, tree, capsys):
        (unit_dir(tree) / guard.LOCK_NAME).unlink()
        assert guard.main(["--root", str(tree)]) == 1
        assert f"ERROR: platform/infra/terragrunt/us-east-1/repo: missing {guard.LOCK_NAME}" in capsys.readouterr().err

    def test_main_returns_one_when_the_table_is_missing(self, tmp_path, capsys):
        assert guard.main(["--root", str(tmp_path)]) == 1
        assert "cannot read checksum table" in capsys.readouterr().err


class TestRefresh:
    def test_refresh_rebuilds_the_table_from_the_lock_files(self, tree):
        requested = []
        sums_body = "\n".join(f"{digest}  {name}" for name, digest in PLATFORM_ZIPS.items())
        sums_body += f"\n{MANIFEST_SUM}  terraform-provider-aws_{PIN}_manifest.json\n"
        registry = {
            "included": [
                {"type": "provider-versions", "attributes": {"version": PIN, "published-at": "2026-12-03T20:04:31Z"}},
                {"type": "other", "attributes": {"version": "9.9.9", "published-at": "2027-01-01T00:00:00Z"}},
            ]
        }

        def fetcher(url):
            requested.append(url)
            return json.dumps(registry).encode() if "registry.terraform.io" in url else sums_body.encode()

        table_path = tree / INFRA / TABLE_NAME
        table_path.write_text(json.dumps({"cutoff": CUTOFF, "providers": {}}), encoding="utf-8")
        guard.refresh_table(tree, table_path, fetcher)
        sums_url = (
            f"https://releases.hashicorp.com/terraform-provider-aws/{PIN}/terraform-provider-aws_{PIN}_SHA256SUMS"
        )
        assert json.loads(table_path.read_text(encoding="utf-8")) == {
            "cutoff": CUTOFF,
            "providers": {
                ADDRESS: {
                    PIN: {
                        "published_at": "2026-12-03T20:04:31Z",
                        "sha256sums_url": sums_url,
                        "sha256sums": dict(
                            sorted(
                                {**PLATFORM_ZIPS, f"terraform-provider-aws_{PIN}_manifest.json": MANIFEST_SUM}.items()
                            )
                        ),
                    }
                }
            },
        }
        assert requested == [
            "https://registry.terraform.io/v2/providers/hashicorp/aws?include=provider-versions",
            sums_url,
        ]
        assert run_check(tree) == []

    def test_third_party_sums_come_from_the_github_release(self):
        assert guard.sha256sums_url("integrations/github", "6.0.0") == (
            "https://github.com/integrations/terraform-provider-github/releases/download/v6.0.0/"
            "terraform-provider-github_6.0.0_SHA256SUMS"
        )

    def test_fetch_failure_is_loud(self):
        with pytest.raises(OSError, match=r"fetching https://127\.0\.0\.1:1/x failed"):
            guard.fetch("https://127.0.0.1:1/x", timeout_seconds=2)


class TestRepository:
    def test_repository_tree_satisfies_the_provider_pin_policy(self):
        assert guard.check(REPO_ROOT, REPO_ROOT / guard.DEFAULT_TABLE) == []

    def test_repository_units_are_discovered_and_each_has_a_lock(self):
        units = [d for d in guard._walk(REPO_ROOT / guard.INFRA_DIR) if guard._is_terragrunt_unit(d)]
        assert len(units) >= 1
        assert all((unit / guard.LOCK_NAME).is_file() for unit in units)
