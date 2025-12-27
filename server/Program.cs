using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

class Program
{
    #region Collection
    private static Dictionary<string, List<Dictionary<string, int>>> collection = new()
    {
        { "SetA", new List<Dictionary<string, int>> { new() { { "One", 1 }, { "Two", 2 } } } },
        { "SetB", new List<Dictionary<string, int>> { new() { { "Three", 3 }, { "Four", 4 } } } },
        { "SetC", new List<Dictionary<string, int>> { new() { { "Five", 5 }, { "Six", 6 } } } },
        { "SetD", new List<Dictionary<string, int>> { new() { { "Seven", 7 }, { "Eight", 8 } } } },
        { "SetE", new List<Dictionary<string, int>> { new() { { "Nine", 9 }, { "Ten", 10 } } } }
    };
    #endregion

    static async Task Main(string[] args)
    {
        #region Input
        Console.Write("Enter server IP: ");
        string ip = Console.ReadLine() ?? "127.0.0.1";
        if (string.IsNullOrWhiteSpace(ip)) ip = "127.0.0.1";

        Console.Write("Enter server port: ");
        string portInput = Console.ReadLine() ?? "8888";
        int port = int.TryParse(portInput, out int p) ? p : 8888;

        Console.Write("Enter encryption key: ");
        string key = Console.ReadLine() ?? "1234";
        if (string.IsNullOrWhiteSpace(key)) key = "1234";
        #endregion

        #region Connection
        TcpListener listener = new TcpListener(IPAddress.Parse(ip), port);
        listener.Start();
        Console.WriteLine($"Server listening on {ip}:{port}");

        while (true)
        {
            TcpClient client = await listener.AcceptTcpClientAsync();
            _ = Task.Run(() => HandleClient(client, key));
        }
        #endregion
    }

    #region Handle Client
    static async Task HandleClient(TcpClient client, string key)
    {
        try
        {
            NetworkStream stream = client.GetStream();
            byte[] buffer = new byte[1024];
            int bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length);
            
            if (bytesRead == 0) return;

            string encryptedMessage = Encoding.UTF8.GetString(buffer, 0, bytesRead);
            string message = Decrypt(encryptedMessage, key);
            
            string[] parts = message.Split('-');
            if (parts.Length != 2)
            {
                await SendMessage(stream, "EMPTY", key);
                return;
            }

            string firstPart = parts[0];
            string secondPart = parts[1];

            if (!collection.ContainsKey(firstPart))
            {
                await SendMessage(stream, "EMPTY", key);
                return;
            }

            var subset = collection[firstPart][0];
            if (!subset.ContainsKey(secondPart))
            {
                await SendMessage(stream, "EMPTY", key);
                return;
            }

            int n = subset[secondPart];
            for (int i = 0; i < n; i++)
            {
                string time = DateTime.Now.ToString("dd-MM-yyyy HH:mm:ss");
                await SendMessage(stream, time, key);
                if (i < n - 1)
                {
                    await Task.Delay(1000);
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error handling client: {ex.Message}");
        }
        finally
        {
            client.Close();
        }
    }
    #endregion

    #region Send Message
    static async Task SendMessage(NetworkStream stream, string message, string key)
    {
        string encrypted = Encrypt(message, key);
        byte[] data = Encoding.UTF8.GetBytes(encrypted + "\n");
        await stream.WriteAsync(data, 0, data.Length);
    }
    #endregion

    #region Encryption and Decryption
    static string Encrypt(string plainText, string key)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = Encoding.UTF8.GetBytes(key.PadRight(32).Substring(0, 32));
            aes.IV = new byte[16];
            aes.Mode = CipherMode.CBC;

            using (ICryptoTransform encryptor = aes.CreateEncryptor())
            {
                byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
                byte[] encrypted = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                return Convert.ToBase64String(encrypted);
            }
        }
    }

    static string Decrypt(string cipherText, string key)
    {
        using (Aes aes = Aes.Create())
        {
            aes.Key = Encoding.UTF8.GetBytes(key.PadRight(32).Substring(0, 32));
            aes.IV = new byte[16];
            aes.Mode = CipherMode.CBC;

            using (ICryptoTransform decryptor = aes.CreateDecryptor())
            {
                byte[] cipherBytes = Convert.FromBase64String(cipherText);
                byte[] decrypted = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
                return Encoding.UTF8.GetString(decrypted);
            }
        }
    }
    #endregion
}
