"""Parse source without importing or executing the inspected project."""
import ast
import tokenize
from io import BytesIO


def walk_nodes(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.children))


def parse_python(content):
    encoding, _ = tokenize.detect_encoding(BytesIO(content).readline)
    tree = ast.parse(content.decode(encoding))
    imports = []
    decisions = 0
    functions = []
    branches = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.comprehension)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend({'specifier': item.name, 'line': node.lineno, 'level': 0, 'members': []} for item in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append({'specifier': node.module or '', 'line': node.lineno,
                            'level': node.level, 'members': [item.name for item in node.names]})
        if isinstance(node, branches):
            decisions += 1
        elif isinstance(node, ast.BoolOp):
            decisions += len(node.values) - 1
        elif isinstance(node, ast.Match):
            decisions += max(0, len(node.cases) - 1)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(node.lineno)
    return {'imports': imports, 'decision_points': decisions, 'functions': len(functions), 'parser': 'python-ast'}


def parse_javascript(content, extension):
    from tree_sitter import Language, Parser
    import tree_sitter_javascript
    import tree_sitter_typescript
    if extension in {'.ts', '.mts', '.cts'}:
        language = tree_sitter_typescript.language_typescript()
    elif extension == '.tsx':
        language = tree_sitter_typescript.language_tsx()
    else:
        language = tree_sitter_javascript.language()
    tree = Parser(Language(language)).parse(content)
    if tree.root_node.has_error:
        raise ValueError('Syntax errors; no partial relationships accepted')
    imports = []
    decisions = functions = 0
    for node in walk_nodes(tree.root_node):
        source = None
        kind = 'static'
        if node.type in {'import_statement', 'export_statement'}:
            source = node.child_by_field_name('source')
        elif node.type == 'call_expression':
            function = node.child_by_field_name('function')
            if function and function.text in {b'require', b'import'}:
                arguments = node.child_by_field_name('arguments')
                if arguments and arguments.named_children:
                    source = arguments.named_children[0]
                    kind = 'literal-call' if source.type == 'string' else 'dynamic-unresolved'
        if source is not None:
            # Decode literal text only. Escaped specifiers remain unresolved rather than guessed.
            specifier = source.text.decode('utf-8')
            if source.type == 'string' and '\\' not in specifier:
                specifier = specifier[1:-1]
            else:
                kind = 'dynamic-unresolved'
                specifier = '<dynamic expression>'
            imports.append({'specifier': specifier, 'line': node.start_point.row + 1, 'kind': kind})
        if node.type in {'if_statement', 'for_statement', 'for_in_statement', 'while_statement', 'do_statement', 'catch_clause', 'ternary_expression', 'switch_case'}:
            decisions += 1
        if node.type == 'binary_expression':
            operator = node.child_by_field_name('operator')
            if operator and operator.text in {b'&&', b'||', b'??'}:
                decisions += 1
        if node.type in {'function_declaration', 'function_expression', 'arrow_function', 'method_definition', 'generator_function_declaration', 'generator_function'}:
            functions += 1
    return {'imports': imports, 'decision_points': decisions, 'functions': functions, 'parser': 'tree-sitter'}
