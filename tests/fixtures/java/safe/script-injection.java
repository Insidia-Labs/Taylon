import javax.script.ScriptEngine;

class Scripts {
    Object version(ScriptEngine engine) throws Exception {
        return engine.eval("1 + 1");
    }
}
