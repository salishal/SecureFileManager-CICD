using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using Microsoft.Data.Sqlite;

// Консольный файловый менеджер: SQLite, PBKDF2, параметризованные запросы,
// ограниченная рабочая папка, безопасный XML и ZIP с лимитами распаковки.
internal static class Program
{
    private const int MaxTextBytes = 2 * 1024 * 1024;
    private const long MaxZipExpandedBytes = 100L * 1024 * 1024;
    private const int MaxZipEntries = 1000;
    private static readonly string Root = Path.GetFullPath(Environment.GetEnvironmentVariable("FILEMANAGER_ROOT") ?? Path.Combine(AppContext.BaseDirectory, "workspace"));
    private static readonly string DbPath = Path.GetFullPath(Environment.GetEnvironmentVariable("FILEMANAGER_DB") ?? Path.Combine(AppContext.BaseDirectory, "filemanager.db"));
    private static SqliteConnection _db = null!;
    private static int _userId;
    private static string _username = "";

    private static async Task Main(string[] args)
    {
        Directory.CreateDirectory(Root);
        _db = new SqliteConnection($"Data Source={DbPath};Foreign Keys=True");
        await _db.OpenAsync();
        await InitializeDb();

        // Неинтерактивная проверка для CI/Docker: проверяем запуск приложения и SQLite.
        if (args.Contains("--self-test", StringComparer.Ordinal))
        {
            Console.WriteLine("Self-test OK: приложение запущено, SQLite инициализирована.");
            await _db.DisposeAsync();
            return;
        }

        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("=== Защищённый файловый менеджер ===");
        if (!await Authenticate()) return;
        Console.WriteLine($"Рабочая папка пользователя: {UserRoot()}");
        while (true)
        {
            Console.WriteLine("\n1 Диски  2 Список файлов  3 Читать  4 Создать/изменить текст  5 Удалить\n" +
                              "6 Сохранить JSON  7 Читать JSON  8 Сохранить XML  9 Читать XML\n" +
                              "10 Создать ZIP  11 Распаковать ZIP  12 История действий  0 Выход");
            Console.Write("Выбор: ");
            switch (Console.ReadLine()?.Trim())
            {
                case "1": ShowDrives(); break;
                case "2": await ListFiles(); break;
                case "3": await ReadText(); break;
                case "4": await WriteText(); break;
                case "5": await DeleteFile(); break;
                case "6": await WriteJson(); break;
                case "7": await ReadJson(); break;
                case "8": await WriteXml(); break;
                case "9": await ReadXml(); break;
                case "10": await CreateZip(); break;
                case "11": await ExtractZip(); break;
                case "12": await ShowAudit(); break;
                case "0": await _db.DisposeAsync(); return;
                default: Console.WriteLine("Нет такого пункта."); break;
            }
        }
    }

    private static async Task InitializeDb()
    {
        string sql = @"
CREATE TABLE IF NOT EXISTS Users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 salt TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS Files(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 filename TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 size INTEGER NOT NULL,
 location TEXT NOT NULL,
 owner_id INTEGER NOT NULL REFERENCES Users(id),
 is_deleted INTEGER NOT NULL DEFAULT 0,
 UNIQUE(owner_id,location));
CREATE TABLE IF NOT EXISTS Operations(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 operation_type TEXT NOT NULL CHECK(operation_type IN ('create','modify','delete','read','zip','unzip','login','register')),
 file_id INTEGER REFERENCES Files(id),
 user_id INTEGER NOT NULL REFERENCES Users(id),
 details TEXT);
CREATE INDEX IF NOT EXISTS IX_Files_Owner ON Files(owner_id);
CREATE INDEX IF NOT EXISTS IX_Operations_UserTime ON Operations(user_id,timestamp);";
        await using var cmd = _db.CreateCommand(); cmd.CommandText = sql; await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<bool> Authenticate()
    {
        Console.Write("Логин: "); string name = (Console.ReadLine() ?? "").Trim();
        if (name.Length is < 3 or > 50 || name is "." or ".." || !name.All(c => char.IsLetterOrDigit(c) || c is '_' or '-' or '.')) { Console.WriteLine("Логин: 3–50 символов; допустимы буквы, цифры, точка, дефис и подчёркивание."); return false; }
        Console.Write("Пароль: "); string password = ReadPassword();
        await using (var find = _db.CreateCommand())
        {
            find.CommandText = "SELECT id,password_hash,salt FROM Users WHERE username=$name";
            find.Parameters.AddWithValue("$name", name);
            await using var reader = await find.ExecuteReaderAsync();
            if (await reader.ReadAsync())
            {
                int id = reader.GetInt32(0); string hash = reader.GetString(1), salt = reader.GetString(2);
                byte[] candidate = Derive(password, Convert.FromBase64String(salt));
                if (CryptographicOperations.FixedTimeEquals(candidate, Convert.FromBase64String(hash)))
                { _userId = id; _username = name; PrepareUserRoot(); await Log("login", null, "Успешная авторизация"); return true; }
                Console.WriteLine("Неверные учётные данные."); return false;
            }
        }
        Console.Write("Пользователь не найден. Зарегистрировать? (y/n): ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase)) return false;
        if (password.Length < 8) { Console.WriteLine("Пароль должен содержать минимум 8 символов."); return false; }
        byte[] saltNew = RandomNumberGenerator.GetBytes(16);
        await using var insert = _db.CreateCommand();
        insert.CommandText = "INSERT INTO Users(username,password_hash,salt) VALUES($n,$h,$s); SELECT last_insert_rowid();";
        insert.Parameters.AddWithValue("$n", name);
        insert.Parameters.AddWithValue("$h", Convert.ToBase64String(Derive(password, saltNew)));
        insert.Parameters.AddWithValue("$s", Convert.ToBase64String(saltNew));
        try { _userId = Convert.ToInt32(await insert.ExecuteScalarAsync()); }
        catch (SqliteException) { Console.WriteLine("Не удалось создать пользователя (возможно, логин занят)."); return false; }
        _username = name; PrepareUserRoot(); await Log("register", null, "Создана учётная запись"); return true;
    }

    private static byte[] Derive(string password, byte[] salt) =>
        PasswordSecurity.Derive(password, salt);

    private static string ReadPassword()
    {
        var b = new StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(true);
            if (k.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (k.Key == ConsoleKey.Backspace) { if (b.Length > 0) b.Length--; continue; }
            if (!char.IsControl(k.KeyChar)) b.Append(k.KeyChar);
        }
        return b.ToString();
    }

    private static string UserRoot() => Path.Combine(Root, "user_" + _userId.ToString(System.Globalization.CultureInfo.InvariantCulture));
    private static void PrepareUserRoot()
    {
        Directory.CreateDirectory(Root);
        if ((File.GetAttributes(Root) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Корневой каталог приложения не должен быть символьной ссылкой.");

        string target = UserRoot();
        string legacy = Path.Combine(Root, _username); // перенос каталога старой версии
        if (!Directory.Exists(target) && Directory.Exists(legacy) &&
            !string.Equals(Path.GetFullPath(target), Path.GetFullPath(legacy),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            if ((File.GetAttributes(legacy) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Старый пользовательский каталог является ссылкой.");
            Directory.Move(legacy, target);
        }
        Directory.CreateDirectory(target);
    }

    private static string SafePath(string relative)
    {
        if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative) || relative.Contains(':'))
            throw new InvalidOperationException("Укажите относительный путь внутри рабочей папки.");
        string basePath = Path.GetFullPath(UserRoot()) + Path.DirectorySeparatorChar;
        string full = Path.GetFullPath(Path.Combine(UserRoot(), relative));
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!full.StartsWith(basePath, comparison))
            throw new InvalidOperationException("Выход за пределы рабочей папки запрещён.");
        EnsureNoLinks(UserRoot(), full);
        return full;
    }
    private static void EnsureNoLinks(string baseDirectory, string target)
    {
        // Не позволяем обходить песочницу через символьные ссылки/reparse points.
        string current = Path.GetFullPath(baseDirectory);
        if (Directory.Exists(current) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("Рабочий каталог не должен быть символьной ссылкой.");
        string relative = Path.GetRelativePath(current, target);
        foreach (string part in relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
        {
            if (part is "." or "" ) continue;
            current = Path.Combine(current, part);
            if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Символьные ссылки внутри рабочей папки запрещены.");
        }
    }
    private static string AskPath(string prompt = "Относительный путь (например, notes.txt): ")
    { Console.Write(prompt); return SafePath(Console.ReadLine() ?? ""); }

    private static void ShowDrives()
    {
        foreach (var d in DriveInfo.GetDrives())
        {
            Console.WriteLine($"{d.Name} | тип: {d.DriveType} | готов: {d.IsReady}");
            if (d.IsReady) Console.WriteLine($"  ФС: {d.DriveFormat}; объём: {FormatBytes(d.TotalSize)}; свободно: {FormatBytes(d.AvailableFreeSpace)}");
        }
    }
    private static string FormatBytes(long n) => $"{n:N0} байт";

    private static async Task ListFiles()
    {
        Directory.CreateDirectory(UserRoot());
        var pending = new Stack<string>(); pending.Push(UserRoot());
        while (pending.Count > 0)
        {
            string dir = pending.Pop();
            foreach (var entry in Directory.EnumerateFileSystemEntries(dir))
            {
                var attr = File.GetAttributes(entry);
                if ((attr & FileAttributes.ReparsePoint) != 0) continue; // не переходить по ссылкам
                if ((attr & FileAttributes.Directory) != 0) pending.Push(entry);
                else { var info = new FileInfo(entry); Console.WriteLine($"{Path.GetRelativePath(UserRoot(), entry)} | {FormatBytes(info.Length)} | {info.LastWriteTime}"); }
            }
        }
    }
    private static async Task ReadText()
    {
        try { var p = AskPath(); var s = await ReadLimitedText(p); Console.WriteLine(s); await UpsertFile(p); await Log("read", p, "Чтение текста"); }
        catch (Exception ex) { Error(ex); }
    }
    private static async Task WriteText()
    {
        try
        {
            var p = AskPath(); Console.WriteLine("Введите текст (строка с единственным . заканчивает ввод):");
            var sb = new StringBuilder(); string? line;
            while ((line = Console.ReadLine()) != ".") { if (line == null) break; sb.AppendLine(line); if (Encoding.UTF8.GetByteCount(sb.ToString()) > MaxTextBytes) throw new InvalidOperationException("Текст превышает лимит 2 MiB."); }
            Directory.CreateDirectory(Path.GetDirectoryName(p)!); bool exists = File.Exists(p);
            await File.WriteAllTextAsync(p, sb.ToString(), new UTF8Encoding(false)); await UpsertFile(p);
            await Log(exists ? "modify" : "create", p, "Запись текстового файла"); Console.WriteLine("Сохранено.");
        } catch (Exception ex) { Error(ex); }
    }
    private static async Task DeleteFile()
    {
        try
        {
            var p = AskPath(); if (!File.Exists(p)) { Console.WriteLine("Файл не найден."); return; }
            Console.Write("Удалить файл? (y/n): "); if (Console.ReadLine()?.Trim().ToLowerInvariant() != "y") return;
            await UpsertFile(p); // фиксируем метаданные перед удалением, в том числе для файла, созданного вне меню
            File.Delete(p); await MarkDeleted(p); await Log("delete", p, "Удалён файл"); Console.WriteLine("Удалено.");
        } catch (Exception ex) { Error(ex); }
    }
    private static async Task WriteJson()
    {
        try
        {
            var p = AskPath("JSON-файл: "); Console.WriteLine("Введите корректный JSON (одна строка):"); string json = Console.ReadLine() ?? "";
            using var doc = JsonDocument.Parse(json); // Проверка синтаксиса до записи
            Directory.CreateDirectory(Path.GetDirectoryName(p)!); bool exists = File.Exists(p);
            await File.WriteAllTextAsync(p, JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
            await UpsertFile(p); await Log(exists ? "modify" : "create", p, "Запись JSON"); Console.WriteLine("JSON сохранён.");
        } catch (Exception ex) { Error(ex); }
    }
    private static async Task ReadJson()
    {
        try { var p = AskPath("JSON-файл: "); string json = await ReadLimitedText(p); using var doc = JsonDocument.Parse(json); Console.WriteLine(JsonSerializer.Serialize(doc.RootElement, new JsonSerializerOptions { WriteIndented = true })); await UpsertFile(p); await Log("read", p, "Чтение JSON"); }
        catch (Exception ex) { Error(ex); }
    }
    private static async Task WriteXml()
    {
        try
        {
            var p = AskPath("XML-файл: "); Console.WriteLine("Введите XML (одна строка):"); string xml = Console.ReadLine() ?? "";
            ValidateXml(xml); Directory.CreateDirectory(Path.GetDirectoryName(p)!); bool exists = File.Exists(p);
            await File.WriteAllTextAsync(p, xml, new UTF8Encoding(false)); await UpsertFile(p); await Log(exists ? "modify" : "create", p, "Запись XML"); Console.WriteLine("XML сохранён.");
        } catch (Exception ex) { Error(ex); }
    }
    private static async Task ReadXml()
    {
        try { var p = AskPath("XML-файл: "); string xml = await ReadLimitedText(p); ValidateXml(xml); Console.WriteLine(xml); await UpsertFile(p); await Log("read", p, "Чтение XML"); }
        catch (Exception ex) { Error(ex); }
    }
    private static void ValidateXml(string xml)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxTextBytes };
        using var sr = new StringReader(xml); using var xr = XmlReader.Create(sr, settings); while (xr.Read()) { }
    }
    private static async Task CreateZip()
    {
        try
        {
            var folder = AskPath("Папка для архива (относительный путь): "); if (!Directory.Exists(folder)) throw new DirectoryNotFoundException();
            var zip = AskPath("Путь выходного ZIP (например, archive.zip): "); if (Directory.Exists(zip)) throw new InvalidOperationException("Путь ZIP не должен быть каталогом.");
            Directory.CreateDirectory(Path.GetDirectoryName(zip)!);
            string folderRoot = Path.GetFullPath(folder) + Path.DirectorySeparatorChar;
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (Path.GetFullPath(zip).StartsWith(folderRoot, comparison)) throw new InvalidOperationException("Архив нельзя создавать внутри архивируемой папки.");
            CheckTreeForLinks(folder);
            string tempZip = zip + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                ZipFile.CreateFromDirectory(folder, tempZip, CompressionLevel.Optimal, false);
                File.Move(tempZip, zip, true); // старый архив заменяется только после успешного создания нового
            }
            finally
            {
                if (File.Exists(tempZip)) File.Delete(tempZip);
            }
            await UpsertFile(zip); await Log("zip", zip, $"Архивирование каталога {Path.GetRelativePath(UserRoot(), folder)}"); Console.WriteLine("ZIP создан.");
        } catch (Exception ex) { Error(ex); }
    }
    private static void CheckTreeForLinks(string folder)
    {
        var pending = new Stack<string>(); pending.Push(folder);
        while (pending.Count > 0)
        {
            foreach (var entry in Directory.EnumerateFileSystemEntries(pending.Pop()))
            {
                var attr = File.GetAttributes(entry);
                if ((attr & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("В архивируемом каталоге обнаружена символьная ссылка.");
                if ((attr & FileAttributes.Directory) != 0) pending.Push(entry);
            }
        }
    }
    private static async Task ExtractZip()
    {
        try
        {
            var zip = AskPath("ZIP-файл: "); var dest = AskPath("Каталог назначения: ");
            if (!File.Exists(zip)) throw new FileNotFoundException();
            EnsureNoLinks(UserRoot(), dest); // Сначала проверяем существующие компоненты пути, затем создаём каталог
            Directory.CreateDirectory(dest);
            using var archive = ZipFile.OpenRead(zip);
            if (archive.Entries.Count > MaxZipEntries) throw new InvalidOperationException("Слишком много элементов в архиве.");
            long total = 0; string destRoot = Path.GetFullPath(dest) + Path.DirectorySeparatorChar;
            var targets = new List<(ZipArchiveEntry Entry, string Target, bool IsDirectory)>();
            var seenTargets = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            foreach (var e in archive.Entries)
            {
                total = checked(total + e.Length);
                if (total > MaxZipExpandedBytes) throw new InvalidOperationException("Превышен лимит распакованных данных (100 MiB).");
                string normalizedName = e.FullName.Replace('\\', '/');
                bool isDirectory = normalizedName.EndsWith('/');
                string trimmed = isDirectory ? normalizedName.TrimEnd('/') : normalizedName;
                if (string.IsNullOrEmpty(trimmed) || normalizedName.StartsWith('/') || normalizedName.Contains(':') || normalizedName.Contains('\0'))
                    throw new InvalidOperationException("В ZIP найдено некорректное имя элемента.");
                if (trimmed.Split('/').Any(part => part is ".." or "." or ""))
                    throw new InvalidOperationException("В ZIP найден небезопасный путь (Zip Slip).");
                string portable = trimmed.Replace('/', Path.DirectorySeparatorChar);
                string target = Path.GetFullPath(Path.Combine(dest, portable));
                var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                if (!target.StartsWith(destRoot, pathComparison)) throw new InvalidOperationException("В архиве обнаружен путь за пределы каталога (Zip Slip).");
                if (!seenTargets.Add(target)) throw new InvalidOperationException("В ZIP есть повторяющиеся пути.");
                EnsureNoLinks(UserRoot(), target);
                targets.Add((e, target, isDirectory));
            }
            long actualExpanded = 0;
            foreach (var item in targets)
            {
                string target = item.Target;
                if (item.IsDirectory) { Directory.CreateDirectory(target); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                await using var input = item.Entry.Open();
                await using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                byte[] buffer = new byte[81920];
                int read;
                while ((read = await input.ReadAsync(buffer)) > 0)
                {
                    actualExpanded = checked(actualExpanded + read);
                    if (actualExpanded > MaxZipExpandedBytes) throw new InvalidOperationException("Фактический размер распаковки превысил лимит 100 MiB.");
                    await output.WriteAsync(buffer.AsMemory(0, read));
                }
                await UpsertFile(target);
            }
            await Log("unzip", zip, $"Распаковка в {Path.GetRelativePath(UserRoot(), dest)}"); Console.WriteLine("Архив распакован.");
        } catch (Exception ex) { Error(ex); }
    }
    private static async Task<string> ReadLimitedText(string p)
    {
        var info = new FileInfo(p); if (!info.Exists) throw new FileNotFoundException(); if (info.Length > MaxTextBytes) throw new InvalidOperationException("Файл превышает лимит чтения 2 MiB.");
        return await File.ReadAllTextAsync(p, Encoding.UTF8);
    }
    private static async Task UpsertFile(string p)
    {
        var f = new FileInfo(p); await using var cmd = _db.CreateCommand();
        cmd.CommandText = @"INSERT INTO Files(filename,created_at,size,location,owner_id,is_deleted) VALUES($name,$date,$size,$path,$uid,0)
ON CONFLICT(owner_id,location) DO UPDATE SET filename=$name,size=$size,is_deleted=0;";
        cmd.Parameters.AddWithValue("$name", f.Name); cmd.Parameters.AddWithValue("$date", f.CreationTimeUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$size", f.Length); cmd.Parameters.AddWithValue("$path", Path.GetRelativePath(UserRoot(), p)); cmd.Parameters.AddWithValue("$uid", _userId);
        await cmd.ExecuteNonQueryAsync();
    }
    private static async Task MarkDeleted(string p)
    {
        await using var cmd = _db.CreateCommand(); cmd.CommandText = "UPDATE Files SET is_deleted=1 WHERE owner_id=$uid AND location=$p";
        cmd.Parameters.AddWithValue("$uid", _userId); cmd.Parameters.AddWithValue("$p", Path.GetRelativePath(UserRoot(), p)); await cmd.ExecuteNonQueryAsync();
    }
    private static async Task Log(string type, string? p, string details)
    {
        long? fileId = null;
        if (p != null)
        {
            await using var f = _db.CreateCommand(); f.CommandText = "SELECT id FROM Files WHERE owner_id=$uid AND location=$p";
            f.Parameters.AddWithValue("$uid", _userId); f.Parameters.AddWithValue("$p", Path.GetRelativePath(UserRoot(), p));
            var value = await f.ExecuteScalarAsync(); if (value != null && value != DBNull.Value) fileId = Convert.ToInt64(value);
        }
        await using var cmd = _db.CreateCommand(); cmd.CommandText = "INSERT INTO Operations(operation_type,file_id,user_id,details) VALUES($t,$f,$u,$d)";
        cmd.Parameters.AddWithValue("$t", type); cmd.Parameters.AddWithValue("$f", (object?)fileId ?? DBNull.Value); cmd.Parameters.AddWithValue("$u", _userId); cmd.Parameters.AddWithValue("$d", details);
        await cmd.ExecuteNonQueryAsync();
    }
    private static async Task ShowAudit()
    {
        await using var cmd = _db.CreateCommand(); cmd.CommandText = "SELECT timestamp,operation_type,details FROM Operations WHERE user_id=$u ORDER BY id DESC LIMIT 100";
        cmd.Parameters.AddWithValue("$u", _userId); await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync()) Console.WriteLine($"{r.GetString(0)} | {r.GetString(1)} | {r.GetString(2)}");
    }
    private static void Error(Exception ex) => Console.WriteLine($"Ошибка: {ex.Message}");
}
