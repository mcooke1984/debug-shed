---
layout: default
title: "SQL injection in .NET: what it is and how to stop it"
date: 2027-01-02
categories: security
published: false
---

# SQL injection in .NET: what it is and how to stop it

## What is SQL injection?

A **SQL injection attack** happens when untrusted or potentially harmful data (usually text entered by a user or received from another source) is included in a SQL query in a way that changes how the query is intended to work.

This can allow an attacker to manipulate the database and make it perform actions that were never intended.

The untrusted data could come from a number of different sources, including:

- An HTTP request (for example, input submitted by a malicious user through a website).
- An LDAP directory.
- An incoming email.
- A third-party REST API.
- The database itself.

### Impact

If a SQL injection attack is successful, an attacker could potentially:

- **Access sensitive information** by reading data stored in the database.
- **Modify or delete data** by inserting, updating or deleting database records.
- **Perform administrative actions** on the database, such as shutting down the database management system.
- **Access files** stored on the database server, or create and write new files to its file system.
- **Execute operating system commands** on the server in some circumstances.

The potential impact depends on the database's configuration, available features and the permissions granted to the database account being targeted.

## The demo setup

To show the problem safely, I built a small console app with an in-memory database and made-up data. Nothing is saved to disk.

```csharp
using Microsoft.Data.Sqlite;

// An in-memory database with made-up data. Nothing is saved to disk.
using var connection = new SqliteConnection("Data Source=:memory:");
connection.Open();

var setup = connection.CreateCommand();
setup.CommandText = @"
    CREATE TABLE Users (Id INTEGER PRIMARY KEY, Name TEXT, Role TEXT, Secret TEXT);
    INSERT INTO Users (Name, Role, Secret) VALUES ('alice', 'user', 'alice-private-note');
    INSERT INTO Users (Name, Role, Secret) VALUES ('bob', 'user', 'bob-private-note');
    INSERT INTO Users (Name, Role, Secret) VALUES ('admin', 'admin', 'admin-secret-key');";
setup.ExecuteNonQuery();
```

## The vulnerable code

This search function joins the input straight into the SQL text:

```csharp
// VULNERABLE: the input is joined straight into the SQL text.
static void SearchVulnerable(SqliteConnection connection, string name)
{
    var command = connection.CreateCommand();
    command.CommandText = "SELECT Name, Role FROM Users WHERE Name = '" + name + "'";
    Console.WriteLine($"SQL run: {command.CommandText}");

    using var reader = command.ExecuteReader();
    while (reader.Read())
        Console.WriteLine($"  -> {reader.GetString(0)} ({reader.GetString(1)})");
}
```

## The attack

A normal search works as expected. Then someone types `' OR '1'='1` into the search box:

```csharp
Console.WriteLine("Normal search for 'alice':");
SearchVulnerable(connection, "alice");

Console.WriteLine("Attack: someone types  ' OR '1'='1  into the search box:");
SearchVulnerable(connection, "' OR '1'='1");
```

The output:

```text
Normal search for 'alice':
SQL run: SELECT Name, Role FROM Users WHERE Name = 'alice'
  -> alice (user)

Attack: someone types  ' OR '1'='1  into the search box:
SQL run: SELECT Name, Role FROM Users WHERE Name = '' OR '1'='1'
  -> alice (user)
  -> bob (user)
  -> admin (admin)
```

The quote at the start of the input closes the string, and `OR '1'='1'` is then treated as part of the query. It is always true, so every row comes back, including the admin.

## The fix: parameters

With a parameter, the SQL text is fixed and the value travels separately:

```csharp
// SAFE: the SQL text is fixed; the value travels separately as a parameter.
static void SearchSafe(SqliteConnection connection, string name)
{
    var command = connection.CreateCommand();
    command.CommandText = "SELECT Name, Role FROM Users WHERE Name = $name";
    command.Parameters.AddWithValue("$name", name);
    Console.WriteLine($"SQL run: {command.CommandText}   (with $name = \"{name}\")");

    using var reader = command.ExecuteReader();
    var found = false;
    while (reader.Read())
    {
        found = true;
        Console.WriteLine($"  -> {reader.GetString(0)} ({reader.GetString(1)})");
    }
    if (!found) Console.WriteLine("  (no matches)");
}
```

The same attack now finds nothing:

```text
Same attack against the safe version:
SQL run: SELECT Name, Role FROM Users WHERE Name = $name   (with $name = "' OR '1'='1")
  (no matches)
```

The database plans the query first and receives the value separately, so `' OR '1'='1` is just a very odd name to look for.

## Traps to watch for

SQL injection vulnerabilities aren't always as obvious as joining user input directly into a SQL query. There are a few common traps to be aware of:

- **Assuming all input is safe:** never assume that user input is trustworthy, even if it comes from a form, an internal system or a trusted third-party service.
- **Relying on input validation alone:** validating or filtering user input is useful, but it should not be your primary defence against SQL injection.
- **Using string concatenation or interpolation:** building SQL queries using `+`, `$` string interpolation or other string formatting techniques can introduce vulnerabilities if untrusted data is included.
- **Forgetting less obvious inputs:** data from APIs, emails, files and even existing database records can contain malicious content.
- **Dynamic SQL:** parameters cannot be used for everything. Dynamically building table names, column names or SQL keywords can still introduce vulnerabilities if these values aren't handled carefully.

The key takeaway is that data should always be treated as data, not as part of the SQL instructions being executed.

## Defence in depth

The best way to protect against SQL injection is to use multiple layers of defence rather than relying on a single security measure.

The most important defence is to use parameterised queries (also known as prepared statements). As demonstrated in the example above, parameters keep user input separate from the SQL query itself, preventing it from being interpreted as SQL code.

Other useful security measures include:

- **Input validation:** check that incoming data matches the expected format, type and length. Reject invalid input where appropriate.
- **Least privilege:** give database accounts only the permissions they actually need. For example, an account used to search for users should not have permission to delete tables or modify unrelated data.
- **Avoid dynamic SQL where possible:** if table or column names need to be dynamic, use an allowlist of permitted values rather than accepting arbitrary input.
- **Safe error handling:** avoid displaying detailed database errors to users, as these can reveal information about the database structure and application.
- **Security testing:** regularly test applications for SQL injection vulnerabilities through code reviews, automated security testing and penetration testing.

Ultimately, parameterised queries should be your primary defence, with these additional measures helping to reduce the potential impact if another vulnerability is introduced.

## Further reading

- [OWASP: SQL injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [Microsoft Learn: SQL injection](https://learn.microsoft.com/en-us/sql/relational-databases/security/sql-injection)
