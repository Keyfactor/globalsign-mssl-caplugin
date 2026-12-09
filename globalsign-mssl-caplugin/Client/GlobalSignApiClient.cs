using System.Globalization;
using System.ServiceModel;
using System.Text;

using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.GlobalSign.Api;
using Keyfactor.Logging;
using Keyfactor.PKI;
using Keyfactor.PKI.Enums.EJBCA;
using Keyfactor.PKI.X509;
using Microsoft.Extensions.Logging;
using Order;
using Query;
using OrderRequestHeader = Order.OrderRequestHeader;
using QueryRequestHeader = Query.QueryRequestHeader;

namespace Keyfactor.Extensions.CAPlugin.GlobalSign.Client;

/// <summary>
/// GlobalSign rejected a renewal with error -6102 (original order not renewable: wrong CN, not issued,
/// already renewed or, as handled by the plugin, already reissued).
/// </summary>
public class GlobalSignRenewalRejectedException : Exception
{
    public GlobalSignRenewalRejectedException(string message) : base(message)
    {
    }
}

public class GlobalSignApiClient
{
    private readonly GlobalSignCAConfig Config;
    private ILogger Logger;
    public ManagedSSLV2 OrderService;
    public GASV1 QueryService;

    public GlobalSignApiClient(GlobalSignCAConfig config, ILogger logger)
    {
        Logger = logger;
        Config = config;
        // Logger = LogHandler.GetClassLogger(this.GetType());
        var enabled =config.Enabled;
        if (!enabled)
        {
            Logger.LogWarning($"The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping config validation and MSSL Client creation...");
            Logger.MethodExit();
            return;
        }
        QueryService = new GASV1Client
        {
            Endpoint = { Address = new EndpointAddress(config.GetUrl(GlobalSignServiceType.QUERY)), Name = "QUERY" }
        };
        OrderService = new ManagedSSLV2Client
        {
            Endpoint = { Address = new EndpointAddress(config.GetUrl(GlobalSignServiceType.ORDER)), Name = "ORDER" }
        };
    }

    public async Task<List<OrderDetail>> GetCertificatesForSyncAsync(
        bool fullSync,
        DateTime? lastSync,
        DateTime startDate,
        int intervalDays)
    {
        Logger.LogDebug("Getting certificates for sync (async)");

        var results = new List<OrderDetail>();
        if (fullSync)
        {
			
			var from = startDate;
            var finalStop = DateTime.UtcNow;

            // first window
            var end = from.AddDays(intervalDays);
            if (end > finalStop) end = finalStop;
            results.AddRange(
                await GetCertificatesByDateRange(from, end));

            // subsequent windows
            while (end < finalStop)
            {
                from = end.AddSeconds(1);
                end = from.AddDays(intervalDays);
                if (end > finalStop) end = finalStop;

                results.AddRange(
                    await GetCertificatesByDateRange(from, end));
            }
        }
        else
        {
            // incremental sync since lastSync, unless lastSync is earlier than startDate, then use that
            var from = lastSync;
			if (from < startDate)
			{
				from = startDate;
			}
            var to = DateTime.UtcNow;

            results.AddRange(
                await GetModifiedOrdersByDateRange(from, to)
            );
        }

        return results;
    }


    private async Task<List<OrderDetail>> GetCertificatesByDateRange(DateTime? fromDate, DateTime? toDate)
    {
        var tmpFromDate = fromDate ?? DateTime.MinValue;
        var tmpToDate = toDate ?? DateTime.UtcNow;
        QbV1GetOrderByDateRangeRequest req = new QbV1GetOrderByDateRangeRequest
        {
            QueryRequestHeader = new Query.QueryRequestHeader
            {
                AuthToken = Config.GetQueryAuthToken()
            },
            FromDate = tmpFromDate.ToString(Config.DateFormatString, DateTimeFormatInfo.InvariantInfo),
            ToDate = tmpToDate.ToString(Config.DateFormatString, DateTimeFormatInfo.InvariantInfo),
            OrderQueryOption = new OrderQueryOption
            {
                ReturnOrderOption = "true",
                ReturnCertificateInfo = "true",
                ReturnFulfillment = "true",
                ReturnOriginalCSR = "true"
            }
        };
        Logger.LogDebug($"Retrieving all orders between {tmpFromDate} and {tmpToDate}");
        var allOrdersResponse = await QueryService.GetOrderByDateRangeAsync(new GetOrderByDateRange(req));

        if (allOrdersResponse.Response.QueryResponseHeader.SuccessCode == 0)
        {
            var retVal = allOrdersResponse.Response.OrderDetails?.ToList() ?? new List<OrderDetail>();
            Logger.LogDebug($"Retrieved {retVal.Count} orders from GlobalSign");
            return retVal;
        }
        else
        {
            int errCode = int.Parse(allOrdersResponse.Response.QueryResponseHeader.Errors[0].ErrorCode);
			StringBuilder sb = new StringBuilder();
            sb.Append($"Unable to retrieve certificates:");
            foreach (var e in allOrdersResponse.Response.QueryResponseHeader.Errors)
            {
                sb.Append($"\n{e.ErrorCode} | {e.ErrorField} | {e.ErrorMessage}");
            }
			Logger.LogError(sb.ToString());
            var gsError = GlobalSignErrorIndex.GetGlobalSignError(errCode);
            Logger.LogError(gsError.DetailedMessage);
            throw new Exception(gsError.Message);
        }
    }

	private async Task<List<OrderDetail>> GetModifiedOrdersByDateRange(DateTime? fromDate, DateTime? toDate)
	{
		var tmpFromDate = fromDate ?? DateTime.MinValue;
		var tmpToDate = toDate ?? DateTime.UtcNow;

		QbV1GetModifiedOrdersRequest req = new QbV1GetModifiedOrdersRequest
		{
			QueryRequestHeader = new QueryRequestHeader
			{
				AuthToken = Config.GetQueryAuthToken()
			},
			FromDate = tmpFromDate.ToString(Config.DateFormatString, DateTimeFormatInfo.InvariantInfo),
			ToDate = tmpToDate.ToString(Config.DateFormatString, DateTimeFormatInfo.InvariantInfo),
			OrderQueryOption = new OrderQueryOption
			{
				ReturnOrderOption = "true",
				ReturnCertificateInfo = "true",
				ReturnFulfillment = "true",
				ReturnOriginalCSR = "true"
			}
		};
		Logger.LogDebug($"Retrieving all modified orders between {tmpFromDate} and {tmpToDate}");
		var modOrdersResponse = await QueryService.GetModifiedOrdersAsync(new GetModifiedOrders(req));

		if (modOrdersResponse.Response.QueryResponseHeader.SuccessCode == 0)
		{
			var retVal = modOrdersResponse.Response.OrderDetails?.ToList() ?? new List<OrderDetail>();
			Logger.LogDebug($"Retrieved {retVal.Count} modified orders from GlobalSign");
			return retVal;
		}
		else
		{
			int errCode = int.Parse(modOrdersResponse.Response.QueryResponseHeader.Errors[0].ErrorCode);
			StringBuilder sb = new StringBuilder();
			sb.Append("Unable to retrieve certificates:");
			foreach (var e in modOrdersResponse.Response.QueryResponseHeader.Errors)
			{
				sb.Append($"\n{e.ErrorCode} | {e.ErrorField} | {e.ErrorMessage}");
			}
			Logger.LogError(sb.ToString());
			var gsError = GlobalSignErrorIndex.GetGlobalSignError(errCode);
			Logger.LogError(gsError.DetailedMessage);
			throw new Exception(gsError.Message);
		}
	}

    public async Task<AnyCAPluginCertificate> PickupCertificateById(string caRequestId)
    {
        Logger.MethodEntry();
        Logger.LogDebug($"Attempting to pick up order with order ID {caRequestId}");

        var request = new QbV1GetOrderByOrderIdRequest
        {
            QueryRequestHeader = new QueryRequestHeader
            {
                AuthToken = Config.GetQueryAuthToken()
            },
            OrderID = caRequestId,
            OrderQueryOption = new OrderQueryOption
            {
                ReturnCertificateInfo = "true",
                ReturnOriginalCSR = "true",
                ReturnFulfillment = "true"
            }
        };

        var wrapper = new GetOrderByOrderID(request);
        var responseWrapper = await QueryService.GetOrderByOrderIDAsync(wrapper);
        var response = responseWrapper.Response;

        if (response.OrderResponseHeader.SuccessCode == 0)
        {
            Logger.LogDebug($"Order with order ID {caRequestId} successfully picked up");
            var orderStatus = (GlobalSignOrderStatus)Enum.Parse(
                typeof(GlobalSignOrderStatus),
                response.OrderDetail.CertificateInfo.CertificateStatus);

            if (orderStatus == GlobalSignOrderStatus.Issued)
            {
                var orderDate = DateTime.TryParse(
                    response.OrderDetail.OrderInfo.OrderDate,
                    out var od)
                    ? od
                    : (DateTime?)null;
                var completeDate = DateTime.TryParse(
                    response.OrderDetail.OrderInfo.OrderCompleteDate,
                    out var cd)
                    ? cd
                    : (DateTime?)null;
                var deactivateDate = DateTime.TryParse(
                    response.OrderDetail.OrderInfo.OrderDeactivatedDate,
                    out var de)
                    ? de
                    : (DateTime?)null;

                Logger.MethodExit();
                return new AnyCAPluginCertificate
                {
                    CARequestID = caRequestId,
                    ProductID = response.OrderDetail.OrderInfo.ProductCode,
                    Status = OrderStatus.ConvertToKeyfactorStatus(orderStatus),
                    CSR = response.OrderDetail.Fulfillment.OriginalCSR,
                    Certificate = response.OrderDetail.Fulfillment.ServerCertificate.X509Cert,
                    RevocationReason = 0,
                    RevocationDate = orderStatus == GlobalSignOrderStatus.Revoked ? deactivateDate : null
                };
            }
        }

        Logger.LogInformation(
            $"Certificate for order ID {caRequestId} was not immediately available. Once issued, it should be picked up by the next gateway sync.");


        var gsError = GlobalSignErrorIndex.GetGlobalSignError(-9916);
        var errorMsg =
            "Unable to pickup certificate during configured pickup window. Check for required approvals in GlobalSign portal. This can also be caused by a delay with GlobalSign, in which case the certificate will get picked up by a future sync";
        Logger.LogError(errorMsg);
        Logger.LogError(gsError.DetailedMessage);
		return new AnyCAPluginCertificate()
		{
			CARequestID = caRequestId,
			Status = (int)EndEntityStatus.INPROCESS                 
		};
    }

    private const int RenewalRejectedErrorCode = 6102;
    private const int MaxReissueHops = 25;
    private const int MaxReissueCandidates = 100;

    /// <summary>
    /// Looks for a reissue of the given order and returns the latest issued order in the reissue chain,
    /// or null if the order has no issued reissue.
    /// GlobalSign only records the child-to-parent link (OrderInfo.OriginalOrderIDForReIssue), so this lists the
    /// orders for the same common name placed since the original and walks the links forward. It is intended for the
    /// rare case where a renewal was rejected (-6102) and should not be called on the normal path.
    /// </summary>
    public async Task<string?> FindLatestReissueOrderId(string orderId)
    {
        Logger.MethodEntry();
        var original = await GetOrderDetailById(orderId);
        var fqdn = original.CertificateInfo?.CommonName;
        if (string.IsNullOrWhiteSpace(fqdn)) fqdn = original.OrderInfo?.DomainName;
        if (string.IsNullOrWhiteSpace(fqdn))
        {
            Logger.LogWarning($"Unable to determine the common name of order {orderId}; cannot search for reissues.");
            return null;
        }

        // A reissue can only exist on or after the original's order date.
        var from = ParseGsDate(original.OrderInfo?.OrderDate) ?? DateTime.UtcNow.AddYears(-3);
        var to = DateTime.UtcNow;
        Logger.LogDebug($"Searching for reissues of order {orderId} (CN {fqdn}) between {from:u} and {to:u}");

        var request = new QbV1GetCertificateOrdersRequest
        {
            QueryRequestHeader = new QueryRequestHeader { AuthToken = Config.GetQueryAuthToken() },
            FQDN = fqdn,
            FromDate = from.ToString(Config.DateFormatString, DateTimeFormatInfo.InvariantInfo),
            ToDate = to.ToString(Config.DateFormatString, DateTimeFormatInfo.InvariantInfo)
        };
        var listResponse = (await QueryService.GetCertificateOrdersAsync(new GetCertificateOrders(request))).Response;
        if (listResponse.QueryResponseHeader.SuccessCode != 0)
        {
            var errors = string.Join("; ",
                listResponse.QueryResponseHeader.Errors?.Select(e => $"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}")
                ?? Array.Empty<string>());
            throw new Exception($"Unable to list GlobalSign orders for {fqdn}: {errors}");
        }

        var candidateIds = (listResponse.SearchOrderDetails ?? Array.Empty<SearchOrderDetail>())
            .Select(o => o.OrderID)
            .Where(id => !string.IsNullOrWhiteSpace(id) && !string.Equals(id, orderId, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Logger.LogDebug($"Found {candidateIds.Count} other order(s) for {fqdn} to check");
        if (candidateIds.Count > MaxReissueCandidates)
        {
            Logger.LogWarning(
                $"More than {MaxReissueCandidates} orders found for {fqdn}; only the first {MaxReissueCandidates} will be checked.");
            candidateIds = candidateIds.Take(MaxReissueCandidates).ToList();
        }

        // Index the candidates by the order they were reissued from.
        var childrenByParent = new Dictionary<string, List<OrderDetail>>(StringComparer.OrdinalIgnoreCase);
        foreach (var candidateId in candidateIds)
        {
            var detail = await GetOrderDetailById(candidateId);
            var info = detail.OrderInfo;
            Logger.LogTrace(
                $"Order {candidateId}: OriginalOrderIDForReIssue='{info?.OriginalOrderIDForReIssue}', OriginalOrderIDForRenewal='{info?.OriginalOrderIDForRenewal}', Status='{detail.CertificateInfo?.CertificateStatus}'");

            var parentId = info?.OriginalOrderIDForReIssue;
            if (string.IsNullOrWhiteSpace(parentId)) continue;

            if (!childrenByParent.TryGetValue(parentId, out var siblings))
                childrenByParent[parentId] = siblings = new List<OrderDetail>();
            siblings.Add(detail);
        }

        // Walk forward from the original: A -> B -> C ...
        var currentId = orderId;
        var hops = 0;
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { orderId };
        while (hops < MaxReissueHops && childrenByParent.TryGetValue(currentId, out var children))
        {
            // Only an issued order can be a renewal target. Prefer the newest if there are several.
            var next = children
                .Where(c => IsIssued(c.CertificateInfo?.CertificateStatus))
                .OrderByDescending(c => ParseGsDate(c.OrderInfo?.OrderDate) ?? DateTime.MinValue)
                .FirstOrDefault();
            var nextId = next?.OrderInfo?.OrderId;
            if (string.IsNullOrWhiteSpace(nextId)) break;

            if (!visited.Add(nextId))
            {
                Logger.LogWarning($"Cycle detected in reissue chain at order {nextId}. Stopping.");
                break;
            }

            Logger.LogDebug($"Order {currentId} was reissued as order {nextId}");
            currentId = nextId;
            hops++;
        }

        Logger.MethodExit();
        return hops == 0 ? null : currentId;
    }

    private async Task<OrderDetail> GetOrderDetailById(string orderId)
    {
        var request = new QbV1GetOrderByOrderIdRequest
        {
            QueryRequestHeader = new QueryRequestHeader { AuthToken = Config.GetQueryAuthToken() },
            OrderID = orderId,
            OrderQueryOption = new OrderQueryOption
            {
                ReturnOrderOption = "true",
                ReturnCertificateInfo = "true"
            }
        };

        var response = (await QueryService.GetOrderByOrderIDAsync(new GetOrderByOrderID(request))).Response;
        if (response.OrderResponseHeader.SuccessCode != 0 || response.OrderDetail == null)
        {
            var errors = string.Join("; ",
                response.OrderResponseHeader.Errors?.Select(e => $"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}")
                ?? Array.Empty<string>());
            throw new Exception($"Unable to retrieve GlobalSign order {orderId}: {errors}");
        }

        return response.OrderDetail;
    }

    private static bool IsIssued(string? certificateStatus)
    {
        return Enum.TryParse<GlobalSignOrderStatus>(certificateStatus, out var status)
               && status == GlobalSignOrderStatus.Issued;
    }

    private static DateTime? ParseGsDate(string? value)
    {
        return DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var d)
            ? d
            : null;
    }

    public async Task<List<GetDomainsDomainDetail>> GetDomains()
    {
        Logger.MethodEntry();
        var requestWrapper = new GetDomains(
            new BmV1GetDomainsRequest
            {
                QueryRequestHeader = new Order.QueryRequestHeader
                {
                    AuthToken = Config.GetOrderAuthToken()
                }
            });

        var responseWrapper = await OrderService.GetDomainsAsync(requestWrapper
            )
            ;
        var response = responseWrapper.Response;

        if (response.QueryResponseHeader.SuccessCode == 0)
        {
            var retVal = response.DomainDetails?.ToList() ?? new List<GetDomainsDomainDetail>();
            Logger.LogDebug($"Successfully retrieved {retVal.Count} domains");
            return retVal;
        }

        var errCode = int.Parse(response.QueryResponseHeader.Errors[0].ErrorCode);
        var gsError = GlobalSignErrorIndex.GetGlobalSignError(errCode);
        Logger.LogError(gsError.DetailedMessage);
        throw new Exception(gsError.Message);
    }

    public async Task<List<SearchMsslProfileDetail>> GetProfiles()
    {
        Logger.MethodEntry();
        var requestWrapper = new GetMSSLProfiles(
            new BmV1GetMsslProfilesRequest
            {
                QueryRequestHeader = new Order.QueryRequestHeader
                {
                    AuthToken = Config.GetOrderAuthToken()
                }
            });

        var responseWrapper = await OrderService.GetMSSLProfilesAsync(requestWrapper)
            ;
        var response = responseWrapper.Response;

        if (response.QueryResponseHeader.SuccessCode == 0)
        {
            var retVal = response.SearchMSSLProfileDetails.ToList();
            Logger.LogDebug($"Successfully retrieved {retVal.Count} profiles");
            return retVal;
        }

        var errCode = int.Parse(response.QueryResponseHeader.Errors[0].ErrorCode);
        var gsError = GlobalSignErrorIndex.GetGlobalSignError(errCode);
        Logger.LogError(gsError.DetailedMessage);
        throw new Exception(gsError.Message);
    }

	public async Task<string> RenewDomain(GlobalSignRenewDomainRequest request)
	{
		Logger.MethodEntry();
		var rawRequest = request.Request;
		Logger.LogTrace($"Renew Domain request details:");
		Logger.LogTrace($"Profile ID: {rawRequest.MSSLProfileID}");
		Logger.LogTrace($"Domain ID: {rawRequest.DomainID}");
		var responsewrapper = await OrderService.RenewalDomainAsync(new RenewalDomain(rawRequest));
		var response = responsewrapper.Response;
		if (response.OrderResponseHeader.SuccessCode == 0)
		{
			Logger.LogDebug("Renewal domain request successfully submitted");
			Logger.MethodExit();
			return response.DnsTXT;
		}
		var errorCode = int.Parse(response.OrderResponseHeader.Errors[0].ErrorCode);
		var err = GlobalSignErrorIndex.GetGlobalSignError(errorCode);
		Logger.MethodExit();
		throw new Exception($"Error while attempting to renew domain: {err.DetailedMessage}");
	}

	public async Task<bool> VerifyDomain(GlobalSignVerifyDomainRequest request)
	{
		Logger.MethodEntry();
		var rawRequest = request.Request;
		Logger.LogTrace($"Verify Domain request details:");
		Logger.LogTrace($"Domain Name: {rawRequest.TagLocation}");
		Logger.LogTrace($"Domain ID: {rawRequest.DomainID}");
		var responsewrapper = await OrderService.VerifyMsslDomainAsync(new VerifyMsslDomain(rawRequest));
		var response = responsewrapper.Response;
		if (response.OrderResponseHeader.SuccessCode == 0)
		{
			Logger.LogDebug("Verify domain request successful");
			Logger.MethodExit();
			return true;
		}
		var errorCode = int.Parse(response.OrderResponseHeader.Errors[0].ErrorCode);
		var err = GlobalSignErrorIndex.GetGlobalSignError(errorCode);
		Logger.MethodExit();
		throw new Exception($"Error while attempting to verify domain: {err.DetailedMessage}");
	}

    public async Task<EnrollmentResult> Enroll(GlobalSignEnrollRequest enrollRequest)
    {
        Logger.MethodEntry();
        var rawRequest = enrollRequest.Request;
        Logger.LogTrace("Request details:");
        Logger.LogTrace($"Profile ID: {rawRequest.MSSLProfileID}");
        Logger.LogTrace($"Domain ID: {rawRequest.MSSLDomainID}");
        Logger.LogTrace(
            $"Contact Info: {rawRequest.ContactInfo.FirstName}, {rawRequest.ContactInfo.LastName}, {rawRequest.ContactInfo.Email}, {rawRequest.ContactInfo.Phone}");
        Logger.LogTrace($"SAN Count: {rawRequest.SANEntries.Count()}");
        if (rawRequest.SANEntries.Count() > 0)
            Logger.LogTrace($"SANs: {string.Join(",", rawRequest.SANEntries.Select(s => s.SubjectAltName))}");
        Logger.LogTrace($"Product Code: {rawRequest.OrderRequestParameter.ProductCode}");
        Logger.LogTrace($"Order Kind: {rawRequest.OrderRequestParameter.OrderKind}");
        if (!string.IsNullOrEmpty(rawRequest.OrderRequestParameter.BaseOption))
            Logger.LogTrace($"Order Base Option: {rawRequest.OrderRequestParameter.BaseOption}");

        var requestwrapper = new PVOrder(rawRequest);
        var responsewrapper = await OrderService.PVOrderAsync(requestwrapper);
        ;
        var response = responsewrapper.Response;
        if (response.OrderResponseHeader.SuccessCode == 0)
        {
            Logger.LogDebug("Enrollment request successfully submitted");
            var certStatus = (GlobalSignOrderStatus)Enum.Parse(typeof(GlobalSignOrderStatus),
                response.PVOrderDetail.CertificateInfo.CertificateStatus);

            switch (certStatus)
            {
                case GlobalSignOrderStatus.Issued:
                    return new EnrollmentResult
                    {
                        CARequestID = response.OrderID,
                        Certificate = response.PVOrderDetail.Fulfillment.ServerCertificate.X509Cert,
                        Status = (int)EndEntityStatus.GENERATED
                    };

                case GlobalSignOrderStatus.PendingApproval:
                case GlobalSignOrderStatus.Waiting:
                    return new EnrollmentResult
                    {
                        CARequestID = response.OrderID,
                        Status = (int)EndEntityStatus.WAITINGFORADDAPPROVAL,
                        StatusMessage = "Enrollment is pending review.  Check GlobalSign Portal for more detail."
                    };
            }
        }

        var errorCode = int.Parse(response.OrderResponseHeader.Errors[0].ErrorCode);
        var err = GlobalSignErrorIndex.GetGlobalSignError(errorCode);
        foreach (var e in response.OrderResponseHeader.Errors)
            Logger.LogError($"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}");
        return new EnrollmentResult
        {
            Status = (int)PKIConstants.Microsoft.RequestDisposition.FAILED,
            StatusMessage = $"Enrollment failed. {err.DetailedMessage}"
        };
    }

    public async Task<EnrollmentResult> Renew(GlobalSignRenewRequest renewRequest)
    {
        Logger.MethodEntry(LogLevel.Debug);
        var requestWrapper = new PVOrder(renewRequest.Request);
        Logger.LogTrace("Request details:");
        Logger.LogTrace($"Profile ID: {requestWrapper.Request.MSSLProfileID}");
        Logger.LogTrace($"Domain ID: {requestWrapper.Request.MSSLDomainID}");
        Logger.LogTrace(
            $"Contact Info: {requestWrapper.Request.ContactInfo.FirstName}, {requestWrapper.Request.ContactInfo.LastName}, {requestWrapper.Request.ContactInfo.Email}, {requestWrapper.Request.ContactInfo.Phone}");
        Logger.LogTrace($"SAN Count: {requestWrapper.Request.SANEntries.Count()}");
        if (requestWrapper.Request.SANEntries.Count() > 0)
            Logger.LogTrace(
                $"SANs: {string.Join(",", requestWrapper.Request.SANEntries.Select(s => s.SubjectAltName))}");

        Logger.LogTrace($"Product Code: {requestWrapper.Request.OrderRequestParameter.ProductCode}");
        Logger.LogTrace($"Order Kind: {requestWrapper.Request.OrderRequestParameter.OrderKind}");
        if (!string.IsNullOrEmpty(requestWrapper.Request.OrderRequestParameter.BaseOption))
            Logger.LogTrace($"Order Base Option: {requestWrapper.Request.OrderRequestParameter.BaseOption}");

        Logger.LogTrace($"Renewal Target: {requestWrapper.Request.OrderRequestParameter.RenewalTargetOrderID}");
        var responseWrapper = await OrderService.PVOrderAsync(requestWrapper);
        ;
        var response = responseWrapper.Response;
        if (response.OrderResponseHeader.SuccessCode == 0)
        {
            Logger.LogDebug("Renewal request successfully submitted");
            var certStatus = (GlobalSignOrderStatus)Enum.Parse(typeof(GlobalSignOrderStatus),
                response.PVOrderDetail.CertificateInfo.CertificateStatus);

            switch (certStatus)
            {
                case GlobalSignOrderStatus.Issued:
                    return new EnrollmentResult
                    {
                        CARequestID = response.OrderID,
                        Certificate = response.PVOrderDetail.Fulfillment.ServerCertificate.X509Cert,
                        Status = (int)EndEntityStatus.GENERATED
                    };

                case GlobalSignOrderStatus.PendingApproval:
                case GlobalSignOrderStatus.Waiting:
                    return new EnrollmentResult
                    {
                        CARequestID = response.OrderID,
                        Status = (int)EndEntityStatus.WAITINGFORADDAPPROVAL,
                        StatusMessage = "Enrollment is pending review.  Check GlobalSign Portal for more detail."
                    };
            }
        }

        var errorCode = int.Parse(response.OrderResponseHeader.Errors[0].ErrorCode);
        var err = GlobalSignErrorIndex.GetGlobalSignError(errorCode);
        foreach (var e in response.OrderResponseHeader.Errors)
            Logger.LogError($"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}");
        if (errorCode <= -101 && errorCode >= -104) // Invalid parameter errors, provide more information
            err.ErrorDetails = string.Format(err.ErrorDetails, response.OrderResponseHeader.Errors[0].ErrorField);

        foreach (var e in response.OrderResponseHeader.Errors)
            Logger.LogError($"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}");

        // -6102: GlobalSign refused to renew the target order. One cause is that the order was reissued and the
        // reissued order is the one that must be renewed. Let the caller decide whether to look for it.
        if (Math.Abs(errorCode) == RenewalRejectedErrorCode)
            throw new GlobalSignRenewalRejectedException($"Enrollment failed. {err.DetailedMessage}");

        return new EnrollmentResult
        {
            Status = (int)PKIConstants.Microsoft.RequestDisposition.FAILED,
            StatusMessage = $"Enrollment failed. {err.DetailedMessage}"
        };
    }


    public async Task<EnrollmentResult> Reissue(GlobalSignReissueRequest reissueRequest, string priorSn)
    {
        Logger.MethodEntry();
        var requestwrapper = new ReIssue(reissueRequest.Request);

        // Synchronous reissue call on QueryService
        var responsewrapper = await QueryService.ReIssueAsync(requestwrapper);
        ;
        var response = responsewrapper.Response;
        if (response.OrderResponseHeader.SuccessCode == 0)
        {
            Logger.LogDebug("Reissue request successfully submitted");

            // Pick up the certificate after reissue
            var pickupResponse = await PickupCertificateById(response.OrderID);

			if (pickupResponse.Status == (int)EndEntityStatus.INPROCESS)
			{
				return new EnrollmentResult
				{
					CARequestID = response.OrderID,
					Status = (int)EndEntityStatus.INPROCESS
				};
			}
            var cert = CertificateConverterFactory.FromPEM(pickupResponse.Certificate).ToX509Certificate2();

            // If newly generated or serial differs, return success
            if (pickupResponse.Status == (int)EndEntityStatus.GENERATED || cert.SerialNumber != priorSn)
                return new EnrollmentResult
                {
                    CARequestID = response.OrderID,
                    Status = (int)EndEntityStatus.GENERATED,
                    Certificate = pickupResponse.Certificate
                };
        }

        // On failure, log all errors and return a failed result
        var err = GlobalSignErrorIndex.GetGlobalSignError(
            int.Parse(response.OrderResponseHeader.Errors[0].ErrorCode));
        foreach (var e in response.OrderResponseHeader.Errors)
            Logger.LogError($"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}");

        return new EnrollmentResult
        {
            Status = (int)EndEntityStatus.FAILED,
            StatusMessage = $"Enrollment failed. {err.DetailedMessage}"
        };
    }

    public async Task<int> RevokeCertificateById(string caRequestId)
    {
        Logger.MethodEntry();
        var request = new BmV1ModifyMsslOrderRequest
        {
            OrderRequestHeader = new OrderRequestHeader { AuthToken = Config.GetOrderAuthToken() },
            OrderID = caRequestId,
            ModifyOrderOperation = "Revoke"
        };

        Logger.LogDebug($"Attempting to revoke certificate with request ID {caRequestId}");
        var wrapper = new ModifyMSSLOrder(request);

        // Call the async revoke operation
        var responseWrapper = await OrderService
                .ModifyMSSLOrderAsync(wrapper)
            ;
        var response = responseWrapper.Response;

        if (response.OrderResponseHeader.SuccessCode == 0)
        {
            Logger.LogDebug($"Certificate with request ID {caRequestId} successfully revoked");
            return (int)EndEntityStatus.REVOKED;
        }

        // Log all errors and throw
        var errCode = int.Parse(response.OrderResponseHeader.Errors[0].ErrorCode);
        foreach (var e in response.OrderResponseHeader.Errors)
            Logger.LogError($"{e.ErrorCode}|{e.ErrorField}|{e.ErrorMessage}");

        var gsError = GlobalSignErrorIndex.GetGlobalSignError(errCode);
        Logger.LogError(gsError.DetailedMessage);
        throw new Exception(gsError.Message);
    }
}