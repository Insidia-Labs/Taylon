import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import javax.persistence.EntityManager;

class Users {
    ResultSet byName(Connection conn, String name) throws SQLException {
        return conn.createStatement().executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // expect: java/sql-injection
    }

    void delete(Connection conn, String id) throws SQLException {
        conn.prepareStatement(String.format("DELETE FROM users WHERE id = %s", id)).execute(); // expect: java/sql-injection
    }

    Object sorted(EntityManager em, String order) {
        return em.createQuery("SELECT u FROM User u ORDER BY " + order).getResultList(); // expect: java/sql-injection
    }
}
