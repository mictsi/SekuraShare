namespace SekuraShare.ViewModels;

public class LocalUserIndexViewModel
{
    public string? StatusMessage { get; set; }
    public IReadOnlyList<LocalUserListItemViewModel> Users { get; set; } = Array.Empty<LocalUserListItemViewModel>();
}