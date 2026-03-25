using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace CaesarConsoleClient
{
    internal class Program
    {
        private static readonly HttpClient client = new HttpClient();
        private static string token = string.Empty;

        private const string DefaultApiUrl = "http://192.168.0.26:5154";
        private const string TokenFileName = "token.txt";

        static async Task Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.InputEncoding = Encoding.UTF8;

            client.BaseAddress = new Uri(DefaultApiUrl);

            LoadTokenFromFile();

            Console.WriteLine("==============================================");
            Console.WriteLine("     КЛИЕНТ-СЕРВЕРНОЕ ПРИЛОЖЕНИЕ: ШИФР ЦЕЗАРЯ");
            Console.WriteLine("==============================================");
            Console.WriteLine("Консольный клиент для работы с Caesar Cipher API");
            Console.WriteLine();

            bool serverAvailable = await CheckServerAsync();
            Console.WriteLine(serverAvailable
                ? "Подключение к серверу: успешно."
                : "Подключение к серверу не выполнено. Проверь адрес API и запуск сервера.");

            while (true)
            {
                if (IsAuthorized())
                {
                    ShowAuthorizedMenu();
                }
                else
                {
                    ShowUnauthorizedMenu();
                }

                Console.Write("Выберите пункт: ");
                string choice = (Console.ReadLine() ?? "").Trim();

                Console.WriteLine();

                try
                {
                    if (IsAuthorized())
                    {
                        bool exit = await HandleAuthorizedMenuAsync(choice);
                        if (exit)
                            return;
                    }
                    else
                    {
                        bool exit = await HandleUnauthorizedMenuAsync(choice);
                        if (exit)
                            return;
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Ошибка клиента: " + ex.Message);
                }

                Console.WriteLine();
                Console.WriteLine("Нажмите Enter для продолжения...");
                Console.ReadLine();
                Console.Clear();
            }
        }

        private static bool IsAuthorized()
        {
            return !string.IsNullOrWhiteSpace(token);
        }

        private static void ShowUnauthorizedMenu()
        {
            Console.WriteLine("------ МЕНЮ: НЕАВТОРИЗОВАННЫЙ ПОЛЬЗОВАТЕЛЬ ------");
            Console.WriteLine("1 - Справка");
            Console.WriteLine("2 - Регистрация");
            Console.WriteLine("3 - Вход");
            Console.WriteLine("4 - Изменить адрес API");
            Console.WriteLine("0 - Выход из программы");
            Console.WriteLine("------------------------------------------------");
            Console.WriteLine("Текущий API: " + client.BaseAddress);
            Console.WriteLine("Статус: пользователь не авторизован");
            Console.WriteLine();
        }

        private static void ShowAuthorizedMenu()
        {
            Console.WriteLine("-------- МЕНЮ: АВТОРИЗОВАННЫЙ ПОЛЬЗОВАТЕЛЬ -------");
            Console.WriteLine("1  - Справка");
            Console.WriteLine("2  - Выход из аккаунта");
            Console.WriteLine("3  - Шифрование текста");
            Console.WriteLine("4  - Дешифрование текста");
            Console.WriteLine("5  - История операций");
            Console.WriteLine("6  - Очистить историю");
            Console.WriteLine("7  - Просмотр логов");
            Console.WriteLine("8  - Сменить пароль");
            Console.WriteLine("9  - Изменить адрес API");
            Console.WriteLine("0  - Выход из программы");
            Console.WriteLine("-------------------------------------------------");
            Console.WriteLine("Текущий API: " + client.BaseAddress);
            Console.WriteLine("Статус: пользователь авторизован");
            Console.WriteLine();
        }

        private static async Task<bool> HandleUnauthorizedMenuAsync(string choice)
        {
            switch (choice)
            {
                case "1":
                    await ShowHelpAsync();
                    return false;
                case "2":
                    await RegisterAsync();
                    return false;
                case "3":
                    await LoginAsync();
                    return false;
                case "4":
                    ChangeApiAddress();
                    return false;
                case "0":
                    Console.WriteLine("Выход из программы.");
                    return true;
                default:
                    Console.WriteLine("Неизвестная команда.");
                    return false;
            }
        }

        private static async Task<bool> HandleAuthorizedMenuAsync(string choice)
        {
            switch (choice)
            {
                case "1":
                    await ShowHelpAsync();
                    return false;
                case "2":
                    Logout();
                    return false;
                case "3":
                    await EncryptOrDecryptAsync("encrypt");
                    return false;
                case "4":
                    await EncryptOrDecryptAsync("decrypt");
                    return false;
                case "5":
                    await ShowHistoryAsync();
                    return false;
                case "6":
                    await ClearHistoryAsync();
                    return false;
                case "7":
                    await ShowLogsAsync();
                    return false;
                case "8":
                    await ChangePasswordAsync();
                    return false;
                case "9":
                    ChangeApiAddress();
                    return false;
                case "0":
                    Console.WriteLine("Выход из программы.");
                    return true;
                default:
                    Console.WriteLine("Неизвестная команда.");
                    return false;
            }
        }

        private static async Task<bool> CheckServerAsync()
        {
            try
            {
                var response = await client.GetAsync("/help");
                return response.IsSuccessStatusCode;
            }
            catch
            {
                return false;
            }
        }

        private static void ApplyAuthorizationHeader()
        {
            client.DefaultRequestHeaders.Authorization = null;

            if (!string.IsNullOrWhiteSpace(token))
            {
                client.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Bearer", token);
            }
        }

        private static bool EnsureAuthorized()
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                Console.WriteLine("Сначала необходимо авторизоваться.");
                return false;
            }

            ApplyAuthorizationHeader();
            return true;
        }

        private static async Task ShowHelpAsync()
        {
            var response = await client.GetAsync("/help");
            string json = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), json);
                return;
            }

            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;

            Console.WriteLine("СПРАВКА ПО СИСТЕМЕ");
            Console.WriteLine();

            if (root.TryGetProperty("app_name", out JsonElement appName))
                Console.WriteLine("Название: " + appName.GetString());

            if (root.TryGetProperty("message", out JsonElement message))
                Console.WriteLine("Сообщение: " + message.GetString());

            if (root.TryGetProperty("algorithm_description", out JsonElement description))
                Console.WriteLine("Описание алгоритма: " + description.GetString());

            if (root.TryGetProperty("available_operations", out JsonElement operations) &&
                operations.ValueKind == JsonValueKind.Array)
            {
                Console.WriteLine();
                Console.WriteLine("Доступные операции:");
                foreach (var item in operations.EnumerateArray())
                {
                    Console.WriteLine("- " + item.GetString());
                }
            }
        }

        private static async Task RegisterAsync()
        {
            Console.Write("Введите имя пользователя: ");
            string username = Console.ReadLine() ?? "";

            Console.Write("Введите пароль: ");
            string password = ReadPassword();

            var requestObject = new
            {
                username,
                password
            };

            string json = JsonSerializer.Serialize(requestObject);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await client.PostAsync("/register", content);
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            Console.WriteLine("Регистрация выполнена успешно.");
            PrintJsonPretty(responseText);

            TryExtractAndSaveToken(responseText);
        }

        private static async Task LoginAsync()
        {
            Console.Write("Введите имя пользователя: ");
            string username = Console.ReadLine() ?? "";

            Console.Write("Введите пароль: ");
            string password = ReadPassword();

            var requestObject = new
            {
                username,
                password
            };

            string json = JsonSerializer.Serialize(requestObject);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await client.PostAsync("/login", content);
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            Console.WriteLine("Авторизация выполнена успешно.");
            PrintJsonPretty(responseText);

            TryExtractAndSaveToken(responseText);
        }

        private static void Logout()
        {
            token = string.Empty;
            client.DefaultRequestHeaders.Authorization = null;

            if (File.Exists(TokenFileName))
                File.Delete(TokenFileName);

            Console.WriteLine("Вы вышли из аккаунта.");
        }

        private static async Task EncryptOrDecryptAsync(string mode)
        {
            if (!EnsureAuthorized())
                return;

            Console.Write(mode == "encrypt"
                ? "Введите текст для шифрования: "
                : "Введите текст для дешифрования: ");

            string text = Console.ReadLine() ?? "";

            Console.Write("Введите ключ сдвига: ");
            if (!int.TryParse(Console.ReadLine(), out int shift))
            {
                Console.WriteLine("Ключ должен быть целым числом.");
                return;
            }

            var requestObject = new
            {
                text,
                shift,
                mode
            };

            string json = JsonSerializer.Serialize(requestObject);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await client.PostAsync("/cipher", content);
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            using JsonDocument doc = JsonDocument.Parse(responseText);
            JsonElement root = doc.RootElement;

            Console.WriteLine(mode == "encrypt"
                ? "Шифрование выполнено успешно."
                : "Дешифрование выполнено успешно.");

            Console.WriteLine();

            if (root.TryGetProperty("source_text", out JsonElement sourceText))
                Console.WriteLine("Исходный текст: " + sourceText.GetString());

            if (root.TryGetProperty("result_text", out JsonElement resultText))
                Console.WriteLine("Результат: " + resultText.GetString());

            if (root.TryGetProperty("shift", out JsonElement shiftElement))
                Console.WriteLine("Ключ: " + shiftElement.GetInt32());
        }

        private static async Task ShowHistoryAsync()
        {
            if (!EnsureAuthorized())
                return;

            var response = await client.GetAsync("/history");
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            using JsonDocument doc = JsonDocument.Parse(responseText);
            JsonElement root = doc.RootElement;

            if (!root.TryGetProperty("history", out JsonElement history) ||
                history.ValueKind != JsonValueKind.Array)
            {
                Console.WriteLine("История операций отсутствует.");
                return;
            }

            if (history.GetArrayLength() == 0)
            {
                Console.WriteLine("История операций пуста.");
                return;
            }

            Console.WriteLine("ИСТОРИЯ ОПЕРАЦИЙ");
            Console.WriteLine(new string('=', 90));

            foreach (var item in history.EnumerateArray())
            {
                int id = item.TryGetProperty("id", out var idEl) ? idEl.GetInt32() : 0;
                string mode = item.TryGetProperty("mode", out var modeEl) ? modeEl.GetString() ?? "" : "";
                int shift = item.TryGetProperty("shift", out var shiftEl) ? shiftEl.GetInt32() : 0;
                string source = GetString(item, "source_text", "SourceText");
                string result = GetString(item, "result_text", "ResultText");
                string createdAt = item.TryGetProperty("createdAt", out var createdEl) ? createdEl.ToString() : "";

                Console.WriteLine($"ID операции : {id}");
                Console.WriteLine($"Режим       : {(mode == "encrypt" ? "Шифрование" : "Дешифрование")}");
                Console.WriteLine($"Ключ        : {shift}");
                Console.WriteLine($"Исходный    : {source}");
                Console.WriteLine($"Результат   : {result}");
                Console.WriteLine($"Дата        : {createdAt}");
                Console.WriteLine(new string('-', 90));
            }
        }
        private static string GetString(JsonElement item, params string[] names)
        {
            foreach (var name in names)
            {
                if (item.TryGetProperty(name, out var el))
                    return el.GetString() ?? "";
            }
            return "";
        }
        private static async Task ClearHistoryAsync()
        {
            if (!EnsureAuthorized())
                return;

            Console.Write("Вы уверены, что хотите очистить историю? (y/n): ");
            string answer = (Console.ReadLine() ?? "").Trim().ToLower();

            if (answer != "y" && answer != "д" && answer != "да")
            {
                Console.WriteLine("Операция отменена.");
                return;
            }

            var response = await client.DeleteAsync("/history");
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            Console.WriteLine("История очищена.");
            PrintJsonPretty(responseText);
        }

        private static async Task ShowLogsAsync()
        {
            if (!EnsureAuthorized())
                return;

            Console.Write("Сколько последних строк логов вывести? ");
            if (!int.TryParse(Console.ReadLine(), out int lines))
            {
                lines = 50;
            }

            var response = await client.GetAsync($"/logs?lines={lines}");
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            using JsonDocument doc = JsonDocument.Parse(responseText);
            JsonElement root = doc.RootElement;

            Console.WriteLine("ЛОГИ ПРИЛОЖЕНИЯ");
            Console.WriteLine();

            if (root.TryGetProperty("logs", out JsonElement logsElement) &&
                logsElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var line in logsElement.EnumerateArray())
                {
                    Console.WriteLine(line.GetString());
                }
            }
            else
            {
                Console.WriteLine("Логи отсутствуют.");
            }
        }

        private static async Task ChangePasswordAsync()
        {
            if (!EnsureAuthorized())
                return;

            Console.Write("Введите старый пароль: ");
            string oldPassword = ReadPassword();

            Console.Write("Введите новый пароль: ");
            string newPassword = ReadPassword();

            var requestObject = new
            {
                oldPassword,
                newPassword
            };

            string json = JsonSerializer.Serialize(requestObject);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var request = new HttpRequestMessage(HttpMethod.Patch, "/change_password")
            {
                Content = content
            };

            var response = await client.SendAsync(request);
            string responseText = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                ShowError(response.StatusCode.ToString(), responseText);
                return;
            }

            Console.WriteLine("Пароль успешно изменён.");
            PrintJsonPretty(responseText);

            TryExtractAndSaveToken(responseText, "new_token");
        }

        private static void ChangeApiAddress()
        {
            Console.Write("Введите новый адрес API: ");
            string newAddress = (Console.ReadLine() ?? "").Trim();

            if (string.IsNullOrWhiteSpace(newAddress))
            {
                Console.WriteLine("Адрес не изменён.");
                return;
            }

            try
            {
                client.BaseAddress = new Uri(newAddress);
                Console.WriteLine("Новый адрес API установлен: " + client.BaseAddress);
            }
            catch
            {
                Console.WriteLine("Некорректный адрес.");
            }
        }

        private static void TryExtractAndSaveToken(string json, string tokenPropertyName = "token")
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                JsonElement root = doc.RootElement;

                if (root.TryGetProperty(tokenPropertyName, out JsonElement tokenElement))
                {
                    string? newToken = tokenElement.GetString();

                    if (!string.IsNullOrWhiteSpace(newToken))
                    {
                        token = newToken;
                        ApplyAuthorizationHeader();
                        SaveTokenToFile();
                        Console.WriteLine("Токен сохранён.");
                    }
                }
            }
            catch
            {
                Console.WriteLine("Не удалось извлечь токен из ответа сервера.");
            }
        }

        private static void SaveTokenToFile()
        {
            File.WriteAllText(TokenFileName, token);
        }

        private static void LoadTokenFromFile()
        {
            if (!File.Exists(TokenFileName))
                return;

            string savedToken = File.ReadAllText(TokenFileName).Trim();

            if (!string.IsNullOrWhiteSpace(savedToken))
            {
                token = savedToken;
                ApplyAuthorizationHeader();
            }
        }

        private static void PrintJsonPretty(string json)
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(json);
                string formatted = JsonSerializer.Serialize(
                    doc.RootElement,
                    new JsonSerializerOptions
                    {
                        WriteIndented = true,
                        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
                    });

                Console.WriteLine(formatted);
            }
            catch
            {
                Console.WriteLine(json);
            }
        }

        private static void ShowError(string statusCode, string responseText)
        {
            Console.WriteLine("Ошибка запроса.");
            Console.WriteLine("Код ответа: " + statusCode);
            Console.WriteLine("Ответ сервера:");

            if (string.IsNullOrWhiteSpace(responseText))
            {
                Console.WriteLine("(пустой ответ)");
                return;
            }

            try
            {
                using JsonDocument doc = JsonDocument.Parse(responseText);
                JsonElement root = doc.RootElement;

                if (root.TryGetProperty("error", out JsonElement errorElement))
                {
                    Console.WriteLine(errorElement.GetString());
                    return;
                }

                PrintJsonPretty(responseText);
            }
            catch
            {
                Console.WriteLine(responseText);
            }
        }

        private static string ReadPassword()
        {
            var sb = new StringBuilder();

            while (true)
            {
                ConsoleKeyInfo key = Console.ReadKey(true);

                if (key.Key == ConsoleKey.Enter)
                {
                    Console.WriteLine();
                    break;
                }

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (sb.Length > 0)
                    {
                        sb.Length--;
                        Console.Write("\b \b");
                    }
                    continue;
                }

                sb.Append(key.KeyChar);
                Console.Write("*");
            }

            return sb.ToString();
        }
    }
}