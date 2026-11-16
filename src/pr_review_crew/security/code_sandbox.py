"""
Security Sandbox and Static AST Validator for LLM-Generated Code.
Ensures generated unit tests and patches do not execute untrusted commands,
exfiltrate secrets, import hazardous modules, or access network/system sinks in CI/CD.
"""

import ast
import logging
from typing import Tuple, List, Set

logger = logging.getLogger("code_security_sandbox")

# High-risk modules strictly prohibited in generated tests
FORBIDDEN_MODULES: Set[str] = {
    "subprocess",
    "socket",
    "http",
    "urllib",
    "requests",
    "httpx",
    "aiohttp",
    "shutil",
    "importlib",
    "builtins",
    "ctypes",
    "pickle",
    "shelve",
    "marshal",
    "pty",
    "multiprocessing",
    "signal",
    "webbrowser",
    "ftplib",
    "poplib",
    "imaplib",
    "smtplib",
    "telnetlib",
    "paramiko",
    "fabric",
}

# Dangerous built-ins and functions that can execute dynamic code or manipulate runtimes
FORBIDDEN_FUNCTIONS: Set[str] = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "input",
    "globals",
    "locals",
}

# Attributes strictly blocked to prevent sandbox breakout, reflection, or secret exfiltration
FORBIDDEN_ATTRIBUTES: Set[str] = {
    "__subclasses__",
    "__globals__",
    "__code__",
    "__builtins__",
    "environ",
    "getenv",
    "putenv",
    "system",
    "popen",
}


class CodeSecurityVisitor(ast.NodeVisitor):
    """
    AST Visitor that inspects code structures for dangerous imports,
    dynamic execution sinks, reflection attacks, and environment exfiltration.
    """

    def __init__(self):
        self.violations: List[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            base_module = alias.name.split(".")[0]
            if base_module in FORBIDDEN_MODULES:
                self.violations.append(
                    f"Forbidden module import: '{alias.name}' at line {node.lineno}"
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            base_module = node.module.split(".")[0]
            if base_module in FORBIDDEN_MODULES:
                self.violations.append(
                    f"Forbidden from-import of module: '{node.module}' at line {node.lineno}"
                )
            elif base_module == "os":
                for alias in node.names:
                    if alias.name in FORBIDDEN_ATTRIBUTES or alias.name in ("environ", "getenv", "system"):
                        self.violations.append(
                            f"Forbidden import from os: '{alias.name}' at line {node.lineno}"
                        )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Check direct call (e.g., eval(), exec(), open())
        if isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_FUNCTIONS:
                self.violations.append(
                    f"Forbidden function call: '{node.func.id}()' at line {node.lineno}"
                )
        # Check method/attribute call (e.g., os.system(), os.environ.get())
        elif isinstance(node.func, ast.Attribute):
            if node.func.attr in FORBIDDEN_ATTRIBUTES:
                self.violations.append(
                    f"Forbidden method/attribute call: '.{node.func.attr}()' at line {node.lineno}"
                )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in FORBIDDEN_ATTRIBUTES:
            # Check specifically for os.environ / os.getenv or reflection escapes
            self.violations.append(
                f"Forbidden attribute access: '.{node.attr}' at line {node.lineno}"
            )
        self.generic_visit(node)


class CodeSecurityValidator:
    """
    Validates Python source code string for syntax and static security compliance.
    """

    @classmethod
    def validate(cls, code: str) -> Tuple[bool, List[str]]:
        """
        Validates that the provided Python code string is syntactically correct
        and free from high-risk security constructs.

        Returns:
            Tuple[bool, List[str]]: (is_safe, list_of_violations)
        """
        if not code or not code.strip():
            return False, ["Code payload is empty."]

        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return False, [f"SyntaxError: {e}"]

        visitor = CodeSecurityVisitor()
        visitor.visit(tree)

        is_safe = len(visitor.violations) == 0
        return is_safe, visitor.violations
