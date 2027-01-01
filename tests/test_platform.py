from pqshift import platform


def test_docker_images_avoid_false_ok_on_unpinned_or_slim():
    assert platform.read_file("Dockerfile", "FROM python:3.12-slim\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM python:3.12-alpine\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM nginx:1.27\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM ubuntu:latest\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM python:3.12-trixie\n")[0].verdict == platform.OK
    assert platform.read_file("Dockerfile", "FROM python:3.12-alpine3.22\n")[0].verdict == platform.OK
    assert platform.read_file("Dockerfile", "FROM python:3.8-slim\n")[0].verdict == platform.OLD
    assert platform.read_file("Dockerfile", "FROM node:24-slim\n")[0].verdict == platform.OK
    assert platform.read_file("Dockerfile", "FROM node:24-alpine3.21\n")[0].verdict == platform.OK
    assert platform.read_file("Dockerfile", "FROM node:24.0.0\n")[0].verdict == platform.OLD
    assert platform.read_file("Dockerfile", "FROM node:24.5.0\n")[0].verdict == platform.OK
    assert platform.read_file("Dockerfile", "FROM node:alpine3.19\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM python:3-slim\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM nginx:1-alpine\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM alpine:3\n")[0].verdict == platform.CHECK
    assert platform.read_file("Dockerfile", "FROM node:20\n")[0].verdict == platform.OLD


def test_pom_and_gradle_ignore_comments_and_pick_lowest_java_version():
    pom = """\
    <project>
      <!-- <java.version>27</java.version> -->
      <properties>
        <java.version>21</java.version>
        <maven.compiler.release>27</maven.compiler.release>
      </properties>
    </project>
    """
    verdict = platform.read_file("pom.xml", pom)[0]
    assert verdict.verdict == platform.OLD and "21" in verdict.message

    gradle = """\
    // jvmToolchain(27)
    java {
        toolchain {
            languageVersion = JavaLanguageVersion.of(17)
        }
    }
    """
    g_verdict = platform.read_file("build.gradle.kts", gradle)[0]
    assert g_verdict.verdict == platform.OLD and "17" in g_verdict.message


def test_docker_compose_images_are_read():
    compose = """\
    services:
      api:
        image: node:20-alpine
      proxy:
        image: nginx:1.27-alpine3.22
    """
    verdicts = platform.read_file("docker-compose.yml", compose)
    assert [(v.rule, v.verdict) for v in verdicts] == [
        ("runtime-node", platform.OLD),
        ("runtime-proxy", platform.OK),
    ]


def test_go_mod_and_summarise():
    old_go = platform.read_file("go.mod", "module x\n\ngo 1.21\n")
    new_go = platform.read_file("service/go.mod", "module y\n\ngo 1.24\n")
    assert old_go[0].verdict == platform.OLD and new_go[0].verdict == platform.OK
    settled = platform.summarise([
        platform.Runtime("runtime-node", platform.CHECK, "Unknown", "step", [("a/package.json", 1, "")]),
        platform.Runtime("runtime-node", platform.OLD, "Node 20", "step", [("Dockerfile", 1, "")]),
    ])
    assert len(settled) == 1 and settled[0].verdict == platform.OLD


def test_platform_node_ranges_cargo_lock_and_compose_defaults():
    assert platform.read_file("package.json", '{"engines": {"node": "22 || 24"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": "22.x || 24.x"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": ">=22.20"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OK
    assert platform.read_file(".nvmrc", "22\n")[0].verdict == platform.CHECK

    cargo_lock = '[[package]]\nname = "rustls"\nversion = "0.23.30"\n\n[[package]]\nname = "rustls"\nversion = "0.21.12"\n'
    assert platform.read_file("Cargo.lock", cargo_lock)[0].verdict == platform.OLD

    compose = "services:\n  api:\n    image: ${API_IMAGE:-node:20-alpine}\n"
    assert platform.read_file("compose.yaml", compose)[0].verdict == platform.OLD

    assert platform.read_file("package.json", '{"engines": {"node": ">=22.20.0 <24.5.0"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": ">=22.20.0 <24"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": ">=22.20.0 <23.0.0"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OK
    assert platform.read_file("package.json", '{"engines": {"node": "20 - 24"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": "~22"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": "~22.20"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OK
    assert platform.read_file("package.json", '{"engines": {"node": ">=22.20.1 <22.20.3"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OK
    assert platform.read_file("package.json", '{"engines": {"node": ">=25 >=20"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OK
    assert platform.read_file("package.json", '{"engines": {"node": ">=20 >=25"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OK
