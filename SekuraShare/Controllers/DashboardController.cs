using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace SekuraShare.Controllers;

[Authorize]
public class DashboardController(IAuthorizationService authorization) : Controller
{
    [HttpGet]
    public async Task<IActionResult> Index()
    {
        if ((await authorization.AuthorizeAsync(User, "UserOrAdmin")).Succeeded)
        {
            return View();
        }

        return (await authorization.AuthorizeAsync(User, "AuditAccess")).Succeeded
            ? RedirectToAction(nameof(AdminController.Audit), "Admin")
            : Forbid();
    }
}