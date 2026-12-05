import javax.script.ScriptEngine;
import org.springframework.expression.spel.standard.SpelExpressionParser;

class Scripts {
    Object run(ScriptEngine engine, String code) throws Exception {
        return engine.eval(code); // expect: java/script-injection
    }

    Object spel(String expr) {
        return new SpelExpressionParser().parseExpression(expr).getValue(); // expect: java/script-injection
    }
}
