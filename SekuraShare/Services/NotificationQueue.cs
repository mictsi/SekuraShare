using System.Threading.Channels;
using SekuraShare.Models;

namespace SekuraShare.Services;

/// <summary>Best-effort notices cannot delay a one-time response. Never queue a secret or link.</summary>
public sealed class NotificationQueue(INotificationEmailService delivery, IAuditLogger audit, ILogger<NotificationQueue> logger)
    : BackgroundService
{
    private readonly Channel<SecureShare> _queue = Channel.CreateBounded<SecureShare>(128);

    public void Enqueue(SecureShare share)
    {
        if (!_queue.Writer.TryWrite(new SecureShare
        {
            Id = share.Id,
            OwnerKey = share.OwnerKey,
            LastAccessedAtUtc = share.LastAccessedAtUtc,
            ExpiresAtUtc = share.ExpiresAtUtc
        }))
        {
            logger.LogWarning("A release notification was dropped because the queue was full.");
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var notice in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                await delivery.NotifyShareAccessedAsync(notice, "recipient", timeout.Token);
            }
            catch (Exception) when (!stoppingToken.IsCancellationRequested)
            {
                await audit.LogAsync("system", "mail-service", "mail.share-access.failed", false,
                    "SecureShare", notice.Id.ToString(), cancellationToken: stoppingToken);
            }
        }
    }
}
