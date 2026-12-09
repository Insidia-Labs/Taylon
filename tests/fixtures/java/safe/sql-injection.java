import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

class Users {
    PreparedStatement byName(Connection conn, String name) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return ps;
    }

    void firstPage(Connection conn) throws SQLException {
        conn.createStatement().executeQuery("SELECT * FROM users LIMIT " + 10);
    }

    void touch(Cache cache, String id) {
        cache.update("user:" + id);
    }
}
