import ast


def parse_literal(text):
    return ast.literal_eval(text)


def constant():
    return eval("1 + 2")


class Model:
    def eval(self):
        return self


def run(model):
    return model.eval()


# eval(user_input) in a comment is not a call
DOC = "eval(user_input) in a string is not a call"
