using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.AspNetCore.Http.Json;
using System.Text.Json.Serialization;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using BCrypt.Net;

// =======================
//      НАСТРОЙКА APP
// =======================
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<AppDbContext>(options =>
{
    options.UseSqlite("Data Source=caesar_cipher.db");
});

builder.Services.Configure<JsonOptions>(options =>
{
    options.SerializerOptions.ReferenceHandler = ReferenceHandler.IgnoreCycles;
    options.SerializerOptions.WriteIndented = true;
});

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// Создание БД
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
}

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

// =======================
//   ВСПОМОГАТЕЛЬНЫЕ МЕТОДЫ
// =======================
static string? ExtractBearerToken(string authHeader)
{
    if (string.IsNullOrWhiteSpace(authHeader))
        return null;

    var match = Regex.Match(authHeader, @"Bearer\s+(.+)", RegexOptions.IgnoreCase);
    return match.Success ? match.Groups[1].Value.Trim() : null;
}

static async Task<User?> GetUserByTokenAsync(AppDbContext db, HttpRequest req)
{
    var authHeader = req.Headers["Authorization"].ToString();
    var token = ExtractBearerToken(authHeader);

    if (string.IsNullOrWhiteSpace(token))
        return null;

    return await db.Users.FirstOrDefaultAsync(u => u.Token == token);
}

static bool IsValidUsername(string username)
{
    if (string.IsNullOrWhiteSpace(username))
        return false;

    return username.Length >= 3 && username.Length <= 50;
}

static bool IsValidPassword(string password)
{
    if (string.IsNullOrWhiteSpace(password))
        return false;

    return password.Length >= 6;
}

static bool IsValidMode(string mode)
{
    return mode == "encrypt" || mode == "decrypt";
}

static bool IsValidShift(int shift)
{
    return shift >= -1000 && shift <= 1000;
}

static async Task LogAccessAsync(AppDbContext db, int? userId, string action, string status, string? details = null)
{
    var log = new AccessLog
    {
        UserId = userId,
        Action = action,
        Status = status,
        Details = details,
        CreatedAt = DateTime.UtcNow
    };

    db.AccessLogs.Add(log);
    await db.SaveChangesAsync();

    await FileLogger.WriteLogAsync($"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] ACTION={action}; STATUS={status}; USER_ID={userId?.ToString() ?? "null"}; DETAILS={details ?? "-"}");
}

static string NormalizeShiftInfo(int shift)
{
    return $"Ключ сдвига: {shift}";
}

// =======================
//        ЭНДПОИНТЫ
// =======================

// 1. Приветствие и справка
app.MapGet("/help", () =>
{
    return Results.Ok(new
    {
        app_name = "Caesar Cipher API",
        message = "Добро пожаловать в систему шифрования и дешифрования текста с использованием шифра Цезаря.",
        algorithm_description = "Шифр Цезаря выполняет циклический сдвиг букв алфавита на фиксированное количество позиций. Поддерживаются латиница, кириллица, а также буквы Ё/ё.",
        available_operations = new[]
        {
            "register - регистрация пользователя",
            "login - авторизация пользователя",
            "cipher - шифрование или дешифрование текста",
            "history - просмотр истории операций",
            "logs - просмотр логов"
        }
    });
})
.WithSummary("Приветствие и справка")
.WithDescription("Возвращает описание системы и краткую справку по алгоритму шифра Цезаря.");

// 2. Регистрация
app.MapPost("/register", async (AppDbContext db, RegisterRequest request) =>
{
    try
    {
        if (!IsValidUsername(request.Username))
        {
            await LogAccessAsync(db, null, "POST /register", "ERROR", "Некорректное имя пользователя");
            return Results.BadRequest(new { error = "Имя пользователя должно содержать от 3 до 50 символов." });
        }

        if (!IsValidPassword(request.Password))
        {
            await LogAccessAsync(db, null, "POST /register", "ERROR", "Некорректный пароль");
            return Results.BadRequest(new { error = "Пароль должен содержать не менее 6 символов." });
        }

        var exists = await db.Users.AnyAsync(u => u.Username == request.Username);
        if (exists)
        {
            await LogAccessAsync(db, null, "POST /register", "ERROR", "Пользователь уже существует");
            return Results.BadRequest(new { error = "Пользователь с таким именем уже существует." });
        }

        var user = new User
        {
            Username = request.Username,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.Password),
            Token = AuthUtils.GenerateToken(),
            CreatedAt = DateTime.UtcNow
        };

        db.Users.Add(user);
        await db.SaveChangesAsync();

        await LogAccessAsync(db, user.Id, "POST /register", "SUCCESS", "Пользователь зарегистрирован");

        return Results.Created("/register", new
        {
            message = "Регистрация выполнена успешно.",
            token = user.Token
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Регистрация пользователя")
.WithDescription("Создаёт нового пользователя, хэширует пароль и выдаёт технический токен.");

// 3. Авторизация
app.MapPost("/login", async (AppDbContext db, LoginRequest request) =>
{
    try
    {
        var user = await db.Users.FirstOrDefaultAsync(u => u.Username == request.Username);
        if (user == null)
        {
            await LogAccessAsync(db, null, "POST /login", "ERROR", "Пользователь не найден");
            return Results.Unauthorized();
        }

        bool passwordValid = BCrypt.Net.BCrypt.Verify(request.Password, user.PasswordHash);
        if (!passwordValid)
        {
            await LogAccessAsync(db, user.Id, "POST /login", "ERROR", "Неверный пароль");
            return Results.Unauthorized();
        }

        user.Token = AuthUtils.GenerateToken();
        await db.SaveChangesAsync();

        await LogAccessAsync(db, user.Id, "POST /login", "SUCCESS", "Успешный вход");

        return Results.Ok(new
        {
            message = "Вход выполнен успешно.",
            token = user.Token
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Авторизация пользователя")
.WithDescription("Проверяет логин и пароль, после чего выдаёт новый технический токен.");

// 4. Смена пароля
app.MapPatch("/change_password", async (AppDbContext db, HttpRequest req, ChangePasswordRequest request) =>
{
    try
    {
        var user = await GetUserByTokenAsync(db, req);
        if (user == null)
            return Results.Unauthorized();

        if (!BCrypt.Net.BCrypt.Verify(request.OldPassword, user.PasswordHash))
        {
            await LogAccessAsync(db, user.Id, "PATCH /change_password", "ERROR", "Неверный старый пароль");
            return Results.BadRequest(new { error = "Неверный старый пароль." });
        }

        if (!IsValidPassword(request.NewPassword))
        {
            await LogAccessAsync(db, user.Id, "PATCH /change_password", "ERROR", "Некорректный новый пароль");
            return Results.BadRequest(new { error = "Новый пароль должен содержать не менее 6 символов." });
        }

        user.PasswordHash = BCrypt.Net.BCrypt.HashPassword(request.NewPassword);
        user.Token = AuthUtils.GenerateToken();
        await db.SaveChangesAsync();

        await LogAccessAsync(db, user.Id, "PATCH /change_password", "SUCCESS", "Пароль изменён");

        return Results.Ok(new
        {
            message = "Пароль успешно изменён.",
            new_token = user.Token
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Смена пароля")
.WithDescription("Изменяет пароль пользователя и обновляет технический токен.");

// 5. Шифрование / дешифрование
app.MapPost("/cipher", async (AppDbContext db, HttpRequest req, CipherRequest request) =>
{
    try
    {
        var user = await GetUserByTokenAsync(db, req);
        if (user == null)
            return Results.Unauthorized();

        if (string.IsNullOrWhiteSpace(request.Text))
        {
            await LogAccessAsync(db, user.Id, "POST /cipher", "ERROR", "Пустой текст");
            return Results.BadRequest(new { error = "Текст не должен быть пустым." });
        }

        if (!IsValidMode(request.Mode))
        {
            await LogAccessAsync(db, user.Id, "POST /cipher", "ERROR", "Некорректный режим");
            return Results.BadRequest(new { error = "Режим должен быть 'encrypt' или 'decrypt'." });
        }

        if (!IsValidShift(request.Shift))
        {
            await LogAccessAsync(db, user.Id, "POST /cipher", "ERROR", "Некорректный ключ");
            return Results.BadRequest(new { error = "Ключ должен быть в диапазоне от -1000 до 1000." });
        }

        string result = request.Mode == "encrypt"
            ? CaesarCipher.Encrypt(request.Text, request.Shift)
            : CaesarCipher.Decrypt(request.Text, request.Shift);

        var operation = new CipherOperation
        {
            UserId = user.Id,
            Mode = request.Mode,
            Shift = request.Shift,
            SourceText = ProtectedTextHelper.Encrypt(request.Text),
            ResultText = ProtectedTextHelper.Encrypt(result),
            CreatedAt = DateTime.UtcNow
        };

        db.CipherOperations.Add(operation);
        await db.SaveChangesAsync();

        await LogAccessAsync(
            db,
            user.Id,
            "POST /cipher",
            "SUCCESS",
            $"{request.Mode}; {NormalizeShiftInfo(request.Shift)}"
        );

        return Results.Ok(new
        {
            message = request.Mode == "encrypt"
                ? "Шифрование выполнено успешно."
                : "Дешифрование выполнено успешно.",
            mode = request.Mode,
            shift = request.Shift,
            source_text = request.Text,
            result_text = result
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Шифрование или дешифрование")
.WithDescription("Выполняет операцию шифрования или дешифрования текста по алгоритму Цезаря с поддержкой кириллицы и латиницы.");

// 6. История операций
app.MapGet("/history", async (AppDbContext db, HttpRequest req) =>
{
    try
    {
        var user = await GetUserByTokenAsync(db, req);
        if (user == null)
            return Results.Unauthorized();

        var operations = await db.CipherOperations
            .Where(o => o.UserId == user.Id)
            .OrderByDescending(o => o.CreatedAt)
            .ToListAsync();

        var result = operations.Select(o => new
        {
            id = o.Id,
            mode = o.Mode,
            shift = o.Shift,
            source_text = ProtectedTextHelper.Decrypt(o.SourceText),
            result_text = ProtectedTextHelper.Decrypt(o.ResultText),
            createdAt = o.CreatedAt
        });

        await LogAccessAsync(db, user.Id, "GET /history", "SUCCESS", "Просмотр истории операций");

        return Results.Ok(new
        {
            history = result
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Получить историю операций")
.WithDescription("Возвращает историю шифрования и дешифрования текущего пользователя.");

// 7. Очистка истории
app.MapDelete("/history", async (AppDbContext db, HttpRequest req) =>
{
    try
    {
        var user = await GetUserByTokenAsync(db, req);
        if (user == null)
            return Results.Unauthorized();

        var operations = db.CipherOperations.Where(o => o.UserId == user.Id);
        db.CipherOperations.RemoveRange(operations);
        await db.SaveChangesAsync();

        await LogAccessAsync(db, user.Id, "DELETE /history", "SUCCESS", "История очищена");

        return Results.Ok(new
        {
            message = "История операций успешно очищена."
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Очистить историю операций")
.WithDescription("Удаляет всю историю шифрования и дешифрования текущего пользователя.");

// 8. Просмотр логов
app.MapGet("/logs", async (AppDbContext db, HttpRequest req, int lines = 50) =>
{
    try
    {
        var user = await GetUserByTokenAsync(db, req);
        if (user == null)
            return Results.Unauthorized();

        if (lines <= 0 || lines > 500)
            lines = 50;

        var logLines = await FileLogger.ReadLastLinesAsync(lines);

        await LogAccessAsync(db, user.Id, "GET /logs", "SUCCESS", $"Просмотр последних {lines} строк логов");

        return Results.Ok(new
        {
            lines_requested = lines,
            logs = logLines
        });
    }
    catch (Exception ex)
    {
        await FileLogger.WriteErrorAsync(ex);
        return Results.Problem("Внутренняя ошибка сервера.");
    }
})
.WithSummary("Просмотр логов")
.WithDescription("Возвращает последние строки лог-файла приложения.");

// =======================
//        ЗАПУСК
// =======================
app.Run();

public partial class Program { }

// =======================
//         DTO
// =======================
public class RegisterRequest
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public class LoginRequest
{
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

public class ChangePasswordRequest
{
    public string OldPassword { get; set; } = string.Empty;
    public string NewPassword { get; set; } = string.Empty;
}

public class CipherRequest
{
    public string Text { get; set; } = string.Empty;
    public int Shift { get; set; }
    public string Mode { get; set; } = string.Empty; // encrypt / decrypt
}

// =======================
//      DB CONTEXT / MODEL
// =======================
public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<CipherOperation> CipherOperations => Set<CipherOperation>();
    public DbSet<AccessLog> AccessLogs => Set<AccessLog>();
}

public class User
{
    public int Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Token { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class CipherOperation
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public string Mode { get; set; } = string.Empty;
    public int Shift { get; set; }
    public string SourceText { get; set; } = string.Empty;
    public string ResultText { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public class AccessLog
{
    public int Id { get; set; }
    public int? UserId { get; set; }
    public string Action { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public string? Details { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

// =======================
//      ШИФР ЦЕЗАРЯ
// =======================
public static class CaesarCipher
{
    private static readonly string RussianUpper = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ";
    private static readonly string RussianLower = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static readonly string EnglishUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static readonly string EnglishLower = "abcdefghijklmnopqrstuvwxyz";

    public static string Encrypt(string text, int shift)
    {
        return Transform(text, shift);
    }

    public static string Decrypt(string text, int shift)
    {
        return Transform(text, -shift);
    }

    private static string Transform(string text, int shift)
    {
        if (string.IsNullOrEmpty(text))
            return text;

        var sb = new StringBuilder(text.Length);

        foreach (char c in text)
        {
            sb.Append(ShiftChar(c, shift));
        }

        return sb.ToString();
    }

    private static char ShiftChar(char c, int shift)
    {
        if (RussianUpper.Contains(c))
            return ShiftFromAlphabet(c, RussianUpper, shift);

        if (RussianLower.Contains(c))
            return ShiftFromAlphabet(c, RussianLower, shift);

        if (EnglishUpper.Contains(c))
            return ShiftFromAlphabet(c, EnglishUpper, shift);

        if (EnglishLower.Contains(c))
            return ShiftFromAlphabet(c, EnglishLower, shift);

        return c;
    }

    private static char ShiftFromAlphabet(char c, string alphabet, int shift)
    {
        int index = alphabet.IndexOf(c);
        int length = alphabet.Length;

        int newIndex = ((index + shift) % length + length) % length;
        return alphabet[newIndex];
    }
}

// =======================
//      ЗАЩИТА ТЕКСТА
// =======================
public static class ProtectedTextHelper
{
    // Для учебного проекта.
    // В реальном приложении ключ должен храниться в конфигурации/секретах, а не в коде.
    private static readonly byte[] Key = SHA256.HashData(Encoding.UTF8.GetBytes("caesar-course-project-secret-key-2026"));
    private static readonly byte[] IV = MD5.HashData(Encoding.UTF8.GetBytes("caesar-course-project-iv"));

    public static string Encrypt(string plainText)
    {
        if (string.IsNullOrEmpty(plainText))
            return string.Empty;

        using var aes = Aes.Create();
        aes.Key = Key;
        aes.IV = IV;

        using var encryptor = aes.CreateEncryptor(aes.Key, aes.IV);
        using var ms = new MemoryStream();
        using (var cs = new CryptoStream(ms, encryptor, CryptoStreamMode.Write))
        using (var sw = new StreamWriter(cs, Encoding.UTF8))
        {
            sw.Write(plainText);
        }

        return Convert.ToBase64String(ms.ToArray());
    }

    public static string Decrypt(string cipherText)
    {
        if (string.IsNullOrEmpty(cipherText))
            return string.Empty;

        using var aes = Aes.Create();
        aes.Key = Key;
        aes.IV = IV;

        using var decryptor = aes.CreateDecryptor(aes.Key, aes.IV);
        using var ms = new MemoryStream(Convert.FromBase64String(cipherText));
        using var cs = new CryptoStream(ms, decryptor, CryptoStreamMode.Read);
        using var sr = new StreamReader(cs, Encoding.UTF8);

        return sr.ReadToEnd();
    }
}

// =======================
//        ЛОГИРОВАНИЕ
// =======================
public static class FileLogger
{
    private static readonly string LogDirectory = Path.Combine(AppContext.BaseDirectory, "logs");
    private static readonly string LogFilePath = Path.Combine(LogDirectory, "application.log");
    private static readonly string ErrorLogFilePath = Path.Combine(LogDirectory, "errors.log");

    public static async Task WriteLogAsync(string message)
    {
        Directory.CreateDirectory(LogDirectory);
        await File.AppendAllTextAsync(LogFilePath, message + Environment.NewLine, Encoding.UTF8);
    }

    public static async Task WriteErrorAsync(Exception ex)
    {
        Directory.CreateDirectory(LogDirectory);

        string errorMessage =
            $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex.GetType().Name}: {ex.Message}{Environment.NewLine}" +
            $"{ex.StackTrace}{Environment.NewLine}" +
            $"{new string('-', 80)}{Environment.NewLine}";

        await File.AppendAllTextAsync(ErrorLogFilePath, errorMessage, Encoding.UTF8);
    }

    public static async Task<List<string>> ReadLastLinesAsync(int lines)
    {
        Directory.CreateDirectory(LogDirectory);

        if (!File.Exists(LogFilePath))
            return new List<string>();

        var allLines = await File.ReadAllLinesAsync(LogFilePath, Encoding.UTF8);
        return allLines.TakeLast(lines).ToList();
    }
}

// =======================
//         AUTH
// =======================
public static class AuthUtils
{
    public static string GenerateToken()
    {
        return Guid.NewGuid().ToString("N");
    }
}