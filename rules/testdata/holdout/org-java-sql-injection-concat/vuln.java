import java.sql.*;
class Q {
    int count(Statement st, String table) throws SQLException {
        return st.executeUpdate("DELETE FROM " + table + " WHERE expired = 1");
    }
}
