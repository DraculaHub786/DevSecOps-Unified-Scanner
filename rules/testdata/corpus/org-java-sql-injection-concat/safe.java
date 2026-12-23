import java.sql.*;
public class UserDao {
    ResultSet find(Connection c, String name) throws SQLException {
        PreparedStatement s = c.prepareStatement("SELECT * FROM users WHERE name = ?");
        s.setString(1, name);
        return s.executeQuery();
    }
}
