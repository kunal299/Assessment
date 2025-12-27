using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

class Program
{
    static async Task Main(string[] args)
    {
        #region Input
        Console.Write("Enter server IP: ");
        string ip = Console.ReadLine() ?? "127.0.0.1";
        if (string.IsNullOrWhiteSpace(ip)) ip = "127.0.0.1";

        Console.Write("Enter server port: ");
        string portInput = Console.ReadLine();
        int port = int.TryParse(portInput, out int p) ? p : 8888;

        Console.Write("Enter encryption key: ");
        string key = Console.ReadLine();
        if (string.IsNullOrWhiteSpace(key)) key = "1234";

        Console.Write("Enter message to send: ");
        string message = Console.ReadLine() ?? "";

        if (string.IsNullOrWhiteSpace(message))
        {
            Console.WriteLine("Message cannot be empty");
            return;
        }
        #endregion

        #region Connection
        try
        {
            TcpClient client = new TcpClient();
            await client.ConnectAsync(ip, port);
            Console.WriteLine($"Connected to {ip}:{port}");

            NetworkStream stream = client.GetStream();

            string encrypted = Encrypt(message, key);
            byte[] data = Encoding.UTF8.GetBytes(encrypted);
            await stream.WriteAsync(data, 0, data.Length);

            byte[] buffer = new byte[1024];
            string remaining = "";
            while (true)
            {
                int bytesRead = await stream.ReadAsync(buffer, 0, buffer.Length);
                if (bytesRead == 0) break;

                remaining += Encoding.UTF8.GetString(buffer, 0, bytesRead);
                
                while (remaining.Contains('\n'))
                {
                    int newlineIndex = remaining.IndexOf('\n');
                    string encryptedMessage = remaining.Substring(0, newlineIndex);
                    remaining = remaining.Substring(newlineIndex + 1);
                    
                    if (!string.IsNullOrEmpty(encryptedMessage))
                    {
                        string decryptedResponse = Decrypt(encryptedMessage, key);
                        Console.WriteLine(decryptedResponse);
                    }
                }
            }
            
            if (!string.IsNullOrEmpty(remaining))
            {
                string decryptedResponse = Decrypt(remaining, key);
                Console.WriteLine(decryptedResponse);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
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