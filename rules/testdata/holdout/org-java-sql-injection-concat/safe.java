import java.sql.*;
class Q {
    int count(Connection c, long id) throws SQLException {
        PreparedStatement p = c.prepareStatement("DELETE FROM sessions WHERE id = ?");
        p.setLong(1, id);
        return p.executeUpdate();
    }
}
