using Microsoft.AspNetCore.Mvc.Testing;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace CaesarCipherApi.Tests;

public class ApiTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly HttpClient _client;

    public ApiTests(CustomWebApplicationFactory factory)
    {
        _client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost")
        });
    }

    // ---------------- HELPERS ----------------

    private static string UniqueUser(string prefix)
        => $"{prefix}_{Guid.NewGuid():N}".Substring(0, 18);

    private static StringContent JsonContent(object obj)
    {
        return new StringContent(
            JsonSerializer.Serialize(obj),
            Encoding.UTF8,
            "application/json");
    }

    private static string GetStringFromJson(string json, string propName)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty(propName).GetString() ?? "";
    }

    private static int GetIntFromJson(string json, string propName)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty(propName).GetInt32();
    }

    private static string GetTokenFromJson(string json, string propName = "token")
    {
        using var doc = JsonDocument.Parse(json);
        var token = doc.RootElement.GetProperty(propName).GetString();

        Assert.False(string.IsNullOrWhiteSpace(token), $"Поле '{propName}' не должно быть пустым");
        return token!;
    }

    private static HttpRequestMessage WithBearer(HttpRequestMessage request, string token)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private async Task<string> RegisterAndGetTokenAsync(string username, string password)
    {
        var response = await _client.PostAsync("/register", JsonContent(new
        {
            username,
            password
        }));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        Assert.Equal("Регистрация выполнена успешно.", GetStringFromJson(json, "message"));

        return GetTokenFromJson(json, "token");
    }

    private async Task<string> LoginAndGetTokenAsync(string username, string password)
    {
        var response = await _client.PostAsync("/login", JsonContent(new
        {
            username,
            password
        }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        Assert.Equal("Вход выполнен успешно.", GetStringFromJson(json, "message"));

        return GetTokenFromJson(json, "token");
    }

    private async Task<string> ExecuteCipherAsync(string token, string text, int shift, string mode)
    {
        var request = WithBearer(new HttpRequestMessage(HttpMethod.Post, "/cipher")
        {
            Content = JsonContent(new
            {
                text,
                shift,
                mode
            })
        }, token);

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        return GetStringFromJson(json, "result_text");
    }

    // ---------------- TESTS ----------------

    [Fact(DisplayName = "1) Справка доступна без авторизации (GET /help)")]
    public async Task Help_ShouldReturnOk()
    {
        var response = await _client.GetAsync("/help");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        Assert.Equal("Caesar Cipher API", GetStringFromJson(json, "app_name"));
    }

    [Fact(DisplayName = "2) Регистрация нового пользователя (POST /register)")]
    public async Task Register_ShouldReturnCreatedAndToken()
    {
        var username = UniqueUser("reg");
        var password = "123456";

        var response = await _client.PostAsync("/register", JsonContent(new
        {
            username,
            password
        }));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        Assert.Equal("Регистрация выполнена успешно.", GetStringFromJson(json, "message"));

        var token = GetTokenFromJson(json);
        Assert.False(string.IsNullOrWhiteSpace(token));
    }

    [Fact(DisplayName = "3) Повторная регистрация с тем же именем запрещена")]
    public async Task Register_DuplicateUser_ShouldReturnBadRequest()
    {
        var username = UniqueUser("dup");
        var password = "123456";

        await RegisterAndGetTokenAsync(username, password);

        var response = await _client.PostAsync("/register", JsonContent(new
        {
            username,
            password
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact(DisplayName = "4) Авторизация зарегистрированного пользователя (POST /login)")]
    public async Task Login_ShouldReturnOkAndToken()
    {
        var username = UniqueUser("login");
        var password = "123456";

        await RegisterAndGetTokenAsync(username, password);

        var token = await LoginAndGetTokenAsync(username, password);
        Assert.False(string.IsNullOrWhiteSpace(token));
    }

    [Fact(DisplayName = "5) Доступ к истории без токена запрещён (GET /history -> 401)")]
    public async Task History_WithoutToken_ShouldReturnUnauthorized()
    {
        var response = await _client.GetAsync("/history");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact(DisplayName = "6) Шифрование текста (POST /cipher, mode=encrypt)")]
    public async Task Cipher_Encrypt_ShouldReturnEncryptedText()
    {
        var username = UniqueUser("enc");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        var request = WithBearer(new HttpRequestMessage(HttpMethod.Post, "/cipher")
        {
            Content = JsonContent(new
            {
                text = "Привет",
                shift = 3,
                mode = "encrypt"
            })
        }, token);

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        var result = GetStringFromJson(json, "result_text");

        Assert.Equal("Тулезх", result);
    }

    [Fact(DisplayName = "7) Дешифрование текста (POST /cipher, mode=decrypt)")]
    public async Task Cipher_Decrypt_ShouldReturnOriginalText()
    {
        var username = UniqueUser("dec");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        var request = WithBearer(new HttpRequestMessage(HttpMethod.Post, "/cipher")
        {
            Content = JsonContent(new
            {
                text = "Тулезх",
                shift = 3,
                mode = "decrypt"
            })
        }, token);

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        var result = GetStringFromJson(json, "result_text");

        Assert.Equal("Привет", result);
    }

    [Fact(DisplayName = "8) Шифрование и последующее дешифрование возвращают исходный текст")]
    public async Task Cipher_EncryptThenDecrypt_ShouldReturnOriginal()
    {
        var username = UniqueUser("cycle");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        var plainText = "Привет Hello Ёжик";
        var encrypted = await ExecuteCipherAsync(token, plainText, 5, "encrypt");
        var decrypted = await ExecuteCipherAsync(token, encrypted, 5, "decrypt");

        Assert.Equal(plainText, decrypted);
    }

    [Fact(DisplayName = "9) Некорректный режим шифрования возвращает ошибку")]
    public async Task Cipher_InvalidMode_ShouldReturnBadRequest()
    {
        var username = UniqueUser("badmode");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        var request = WithBearer(new HttpRequestMessage(HttpMethod.Post, "/cipher")
        {
            Content = JsonContent(new
            {
                text = "Привет",
                shift = 3,
                mode = "wrong_mode"
            })
        }, token);

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact(DisplayName = "10) После операций история пользователя содержит записи")]
    public async Task History_ShouldContainOperations()
    {
        var username = UniqueUser("hist");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        await ExecuteCipherAsync(token, "Привет", 3, "encrypt");
        await ExecuteCipherAsync(token, "Khoor", 3, "decrypt");

        var request = WithBearer(new HttpRequestMessage(HttpMethod.Get, "/history"), token);
        var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);

        var history = doc.RootElement.GetProperty("history").EnumerateArray().ToList();

        Assert.NotEmpty(history);
        Assert.True(history.Count >= 2);
    }

    [Fact(DisplayName = "11) Очистка истории удаляет все записи пользователя")]
    public async Task ClearHistory_ShouldRemoveAllOperations()
    {
        var username = UniqueUser("clear");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        await ExecuteCipherAsync(token, "Тест", 2, "encrypt");

        var deleteRequest = WithBearer(new HttpRequestMessage(HttpMethod.Delete, "/history"), token);
        var deleteResponse = await _client.SendAsync(deleteRequest);

        Assert.Equal(HttpStatusCode.OK, deleteResponse.StatusCode);

        var getRequest = WithBearer(new HttpRequestMessage(HttpMethod.Get, "/history"), token);
        var getResponse = await _client.SendAsync(getRequest);

        Assert.Equal(HttpStatusCode.OK, getResponse.StatusCode);

        var json = await getResponse.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);

        var history = doc.RootElement.GetProperty("history").EnumerateArray().ToList();
        Assert.Empty(history);
    }

    [Fact(DisplayName = "12) Смена пароля выдаёт новый токен")]
    public async Task ChangePassword_ShouldReturnNewToken()
    {
        var username = UniqueUser("pwd");
        var oldPassword = "oldpass1";
        var newPassword = "newpass1";

        var oldToken = await RegisterAndGetTokenAsync(username, oldPassword);

        var request = WithBearer(new HttpRequestMessage(HttpMethod.Patch, "/change_password")
        {
            Content = JsonContent(new
            {
                oldPassword,
                newPassword
            })
        }, oldToken);

        var response = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        Assert.Equal("Пароль успешно изменён.", GetStringFromJson(json, "message"));

        var newToken = GetTokenFromJson(json, "new_token");
        Assert.NotEqual(oldToken, newToken);
    }

    [Fact(DisplayName = "13) После смены пароля старый пароль больше не работает, новый работает")]
    public async Task ChangePassword_ShouldInvalidateOldPassword()
    {
        var username = UniqueUser("pwd2");
        var oldPassword = "oldpass1";
        var newPassword = "newpass1";

        var token = await RegisterAndGetTokenAsync(username, oldPassword);

        var changeRequest = WithBearer(new HttpRequestMessage(HttpMethod.Patch, "/change_password")
        {
            Content = JsonContent(new
            {
                oldPassword,
                newPassword
            })
        }, token);

        var changeResponse = await _client.SendAsync(changeRequest);
        Assert.Equal(HttpStatusCode.OK, changeResponse.StatusCode);

        var oldLoginResponse = await _client.PostAsync("/login", JsonContent(new
        {
            username,
            password = oldPassword
        }));

        Assert.Equal(HttpStatusCode.Unauthorized, oldLoginResponse.StatusCode);

        var newLoginResponse = await _client.PostAsync("/login", JsonContent(new
        {
            username,
            password = newPassword
        }));

        Assert.Equal(HttpStatusCode.OK, newLoginResponse.StatusCode);
    }

    [Fact(DisplayName = "14) Просмотр логов доступен авторизованному пользователю")]
    public async Task Logs_ShouldReturnOk()
    {
        var username = UniqueUser("logs");
        var token = await RegisterAndGetTokenAsync(username, "123456");

        await ExecuteCipherAsync(token, "Привет", 1, "encrypt");

        var request = WithBearer(new HttpRequestMessage(HttpMethod.Get, "/logs?lines=10"), token);
        var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);

        Assert.True(doc.RootElement.TryGetProperty("logs", out _));
    }
}