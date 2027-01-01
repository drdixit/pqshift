"""All text that a person reads on the page follows the rules of ASD-STE100 that a program can check.

This is not a full check: the STE dictionary is not in the repo. It finds long sentences, contractions,
"-ing" verbs, and frequent words that STE replaces with a simpler one."""
import ast
import re

import pytest
from conftest import ROOT

PACKAGE = ROOT / "pqshift"
MAX_WORDS = 20
# Nouns and technical names that end in "ing", and are not verbs here
ING = {"string", "thing", "nothing", "during", "setting", "settings", "ring", "operating"}
NOT_STE = {
    "should", "may", "might", "need", "needs", "ensure", "check whether", "verify whether", "utilize", "via", "please", "fix", "once",
    "allow", "allows", "ship", "ships", "try again", "in order to", "a few", "upcoming", "currently", "just", "click", "failed",
}
SERVER = "antigravity checks_other claude claude_login config languages milestones plan platform ranking review rules scanner signing steps target triage workspace web/app".split()
# Text for the terminal, for the AI, or for a program that calls the API
SKIP = (
    "Open this URL", "Paste the auth", "Reply is not", "Your previous reply", "Do not call any", "Return ", "Review page", "JSON body", "Unknown ", "Duplicate JSON", "Reserved ",
    "Apply model", "This is a settings or build", "You help a bank", "PHP core", "With OpenSSL 3.5 the", "RustCrypto", "CryptoKit on iOS 26 and",
    "What the ", "Java 24+", "Go 1.24+", "Node.js 24.7+", "OpenSSL 3.5+",
)


def problems(text: str) -> list[str]:
    text = re.sub(r"`[^`]*`|https?://\S+", "X", text)
    found = [f"contraction {word!r}" for word in re.findall(r"\b(?:\w+n['’]t|(?:it|that|there|you|we|they|I)['’](?:s|re|ll|ve|d))\b", text, re.I)]
    for sentence in re.split(r"(?<=[.?!:])\s+", text):
        words = re.findall(r"[\w][\w.\-/']*", sentence)
        if len(words) > MAX_WORDS:
            found.append(f"{len(words)} words: {sentence}")
        found += [f"-ing word {word!r}" for word in words if re.fullmatch(r"[a-z]{2,}ing", word.lower()) and word.lower() not in ING]
    found += [f"not STE: {word!r}" for word in NOT_STE if re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", text, re.I)]
    return found


def page_text() -> list[str]:
    source = (PACKAGE / "web/static/text.js").read_text(encoding="utf-8")
    source = source.split("export const text = {", 1)[1].split("\n};", 1)[0]
    source = re.sub(r"^\s*//.*$|\s//\s.*$", "", source, flags=re.M)
    source = re.sub(r"\[/\^.*?/,", "[", source)  # patterns for names from older drafts
    out = re.findall(r'"((?:[^"\\\n]|\\.)*)"', re.sub(r'"([\w ]+)":', "", source.replace('\\"', "'")))
    return out + [re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "X", part) for part in re.findall(r"`([^`]*)`", source)]


def server_text(module: str) -> list[str]:
    tree = ast.parse((PACKAGE / f"{module}.py").read_text(encoding="utf-8"))
    docs = {id(node.body[0].value) for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and isinstance(node.body[0], ast.Expr)}
    parts = {id(part) for node in ast.walk(tree) if isinstance(node, ast.JoinedStr) for part in ast.walk(node) if part is not node}
    out = []
    for node in ast.walk(tree):
        if id(node) in docs or id(node) in parts:
            continue
        if isinstance(node, ast.JoinedStr):
            text = "".join(str(part.value) if isinstance(part, ast.Constant) else "X" for part in node.values)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        else:
            continue
        text = text.strip()
        if text.count(" ") > 2 and text[:1].isupper() and not text.startswith(SKIP):
            out.append(text)
    return out


def report(texts: list[str]) -> str:
    return "\n".join(f"{text!r}: {', '.join(found)}" for text in texts if (found := problems(text)))


def test_the_check_itself_finds_bad_text():
    assert problems("The file isn't here.") and problems("AI is writing the code.") and problems("You should verify it.")
    assert problems(" ".join(["word"] * 21)) and not problems("Make sure that the setting is correct.")


def test_the_page_text_follows_ste():
    texts = page_text()
    assert len(texts) > 150 and "Do you approve this change?" in texts
    assert not report(texts), report(texts)


@pytest.mark.parametrize("module", SERVER)
def test_the_server_text_follows_ste(module):
    assert not report(server_text(module)), report(server_text(module))


def test_no_page_file_writes_its_own_sentences():
    """Sentences in the other files would escape the check above."""
    sentence_patterns = (
        r'"([A-Z][a-z]+(?: [\w\'’]+){2,}[.?!]?)"',
        r"'([A-Z][a-z]+(?: [\w\"’]+){2,}[.?!]?)'",
        r"`([A-Z][a-z]+(?: [\w'\"’]+){2,}[.?!]?)`",
    )
    for file in (PACKAGE / "web/static").glob("*.js"):
        if file.name != "text.js":
            source = re.sub(r"/\*.*?\*/|(?<![:\"'])//.*", "", file.read_text(encoding="utf-8"))
            found = [text for pattern in sentence_patterns for text in re.findall(pattern, source)]
            assert not found, f"{file.name}: {found}"
