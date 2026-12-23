using System.Data.SqlClient;
class Repo {
    void Find(SqlConnection c, string name) {
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @n", c);
        cmd.Parameters.AddWithValue("@n", name);
        cmd.ExecuteReader();
    }
}
